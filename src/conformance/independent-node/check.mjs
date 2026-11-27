// A second checker written for Node from the v1 README and the JSON files, without this repository's Python code.
// No project runtime imports; expect is consulted only after computing a verdict.
import {readFileSync} from 'node:fs';
import {resolve, dirname} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash, createPublicKey, verify} from 'node:crypto';

export function canonical(value) {
  if (value === null || typeof value === 'boolean') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) throw new Error('malformed');
    return JSON.stringify(value);
  }
  if (typeof value === 'string') {
    if (!value.isWellFormed()) throw new Error('malformed');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (typeof value === 'object') return '{' + Object.keys(value).sort().map(
    k => canonical(k) + ':' + canonical(value[k])).join(',') + '}';
  throw new Error('malformed');
}
function reject(code) { throw new Error(code); }
function decode(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s)) reject('malformed');
  const b = Buffer.from(s, 'base64url');
  if (b.toString('base64url') !== s) reject('malformed');
  return b;
}
function matches(x, type) {
  if (type === 'null') return x === null;
  if (type === 'array') return Array.isArray(x);
  if (type === 'object') return x !== null && typeof x === 'object' && !Array.isArray(x);
  if (type === 'integer') return typeof x === 'number' && Number.isInteger(x);
  if (type === 'number') return typeof x === 'number' && Number.isFinite(x);
  return typeof x === type;
}
export function checker(schemas) {
  function shape(o, typ) {
    if (!matches(o, 'object') || !schemas[typ]) reject('malformed');
    const fields = {v:['integer'], typ:['string'], ...schemas[typ], sig:['string']};
    if (Object.keys(o).sort().join('\0') !== Object.keys(fields).sort().join('\0')) reject('malformed');
    for (const [k, types] of Object.entries(fields)) if (!types.some(t => matches(o[k], t))) reject('malformed');
    if (o.v !== 1 || o.typ !== typ) reject('malformed');
  }
  function signed(o, typ, pub, kid) {
    shape(o, typ);
    const raw = decode(pub);
    decode(kid);
    if (raw.length !== 32 || createHash('sha256').update(raw).digest('base64url') !== kid) reject('bad_key');
    const sig = decode(o.sig);
    const {sig: omitted, ...body} = o;
    const bytes = Buffer.from('nlip-trail/v1/' + typ + '\n' + canonical(body));
    const key = createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),raw]), format:'der',type:'spki'});
    if (sig.length !== 64 || !verify(null, bytes, key, sig)) reject('bad_signature');
  }
  function lifecycle(v) {
    const r = v.request, typ = v.typ, c = v.current_credential;
    shape(r, typ);
    if (typ === 'enrol') signed(r, typ, r.pub, r.kid);
    else if (typ === 'renew' || typ === 'rotate') {
      if (!c || r.kid !== c.kid || r.identity !== c.sub) reject('no_credential');
      signed(r, typ, c.pub, c.kid);
      if (typ === 'rotate') {
        const n = r.new;
        shape(n, 'rotate_new');
        if (n.identity !== r.identity || n.old_kid !== r.kid || n.jti !== r.jti || n.iat !== r.iat) reject('malformed');
        if (n.kid === r.kid) reject('key_reused');
        signed(n, 'rotate_new', n.pub, n.kid);
      }
    } else reject('malformed');
  }
  // Message rules: conformance/v1/README.md, "Checking a whole message".
  function message(v, context) {
    const {receiver, window_seconds: window, max_skew_seconds: skew, login_server_keys: anchors} = context;
    const now = Object.hasOwn(v, 'now') ? v.now : context.now;
    const digest = x => createHash('sha256').update(canonical(x)).digest('base64url');
    const keyId = pub => createHash('sha256').update(decode(pub)).digest('base64url');
    function normalise(o, primary) {
      if (!matches(o, 'object')) reject('malformed');
      const fields = primary ? ['format','subformat','content','messagetype','submessages'] : ['format','subformat','content','label'];
      const out = Object.create(null);
      for (const [name, value] of Object.entries(o)) {
        const lower = name.toLowerCase();
        const k = lower === 'message_type' ? 'messagetype' : lower;
        if (!fields.includes(k) || Object.hasOwn(out,k)) reject('malformed');
        out[k] = value;
      }
      for (const k of ['format','subformat','content']) if (!Object.hasOwn(out,k)) reject('malformed');
      if (typeof out.format !== 'string' || typeof out.subformat !== 'string') reject('malformed');
      out.format = out.format.toLowerCase();
      if (!['text','token','structured','binary','location','generic'].includes(out.format)) reject('malformed');
      const optional = primary ? 'messagetype' : 'label';
      if (!Object.hasOwn(out,optional)) out[optional] = null;
      if (out[optional] !== null && typeof out[optional] !== 'string') reject('malformed');
      if (primary && Object.hasOwn(out,'submessages')) {
        if (!Array.isArray(out.submessages) || !out.submessages.length) reject('malformed');
        out.submessages = out.submessages.map(x=>normalise(x,false));
      }
      return out;
    }
    const m = normalise(v.message,true);
    const part = p => ({format:p.format,subformat:p.subformat,content:p.content,label:p.label ?? null});
    const isEnvelope = p => p.format === 'structured' && p.subformat.toLowerCase() === 'nlip-trail+json';
    const subs = m.submessages ?? [];
    const envelopes = subs.filter(isEnvelope);
    if (envelopes.length > 1) reject('duplicate_envelope');
    if (isEnvelope(m)) reject('malformed');
    if (!envelopes.length) reject('no_envelope');
    const env = envelopes[0].content;
    if (!matches(env,'object')) reject('malformed');
    if (Object.keys(env).some(k=>!['v','creds','proof','origin','notes','receipt','grant'].includes(k)) ||
        !['v','creds','proof'].every(k=>Object.hasOwn(env,k)) || env.v !== 1 ||
        !Array.isArray(env.creds) || env.creds.length > 19 ||
        (Object.hasOwn(env,'notes') && (!Array.isArray(env.notes) || env.notes.length > 16))) reject('malformed');
    const credentials = new Map();
    for (const c of env.creds) {
      shape(c,'cred');
      if (credentials.has(c.kid)) reject('malformed');
      credentials.set(c.kid,c);
    }
    const parts = [part(m),...subs.filter(p=>!isEnvelope(p)).map(part)];
    const wireHash = digest({messagetype:m.messagetype,parts});
    const contentHash = digest({messagetype:m.messagetype,parts:parts.filter(p=>p.format!=='token')});
    const trailHash = digest({origin:env.origin ?? null,notes:env.notes ?? [],receipt:env.receipt ?? null,grant:env.grant ?? null});
    function admit(o,typ,field) {
      shape(o,typ);
      const c = credentials.get(o.kid);
      if (!c) reject('no_credential');
      const identity = o[field];
      const pieces = identity.split('@');
      if (pieces.length !== 2 || !pieces.every(Boolean)) reject('malformed');
      const org = pieces[1];
      if (c.sub !== identity || c.org !== org || c.kid !== o.kid) reject('credential_mismatch');
      if (!Object.hasOwn(anchors,org)) reject('untrusted_org');
      const anchor = anchors[org];
      if (c.iss_kid !== keyId(anchor)) reject('untrusted_issuer');
      signed(c,'cred',anchor,c.iss_kid);
      if (!(c.iat-skew <= now && now < c.exp)) reject('credential_expired');
      if (keyId(c.pub) !== o.kid) reject('bad_key');
      signed(o,typ,c.pub,o.kid);
    }
    const proof = env.proof;
    admit(proof,'proof','sender');
    if (proof.aud !== receiver) reject('wrong_audience');
    if (proof.reply_to !== null) reject('wrong_reply');
    if (!(now-window <= proof.iat && proof.iat <= now+skew)) reject('stale');
    if (proof.wire_hash !== wireHash) reject('message_altered');
    if (proof.env_hash !== trailHash) reject('trail_altered');
    const origin = env.origin;
    if (origin === undefined || origin === null) reject('no_origin');
    admit(origin,'origin','iss');
    if (!(origin.iat <= now+skew && origin.exp > origin.iat && now < origin.exp)) reject('stale');
    let previous = origin, party = origin.iss, next = origin.aud, output = digest(origin.content);
    const seen = new Set([origin.iss]);
    for (const [i,n] of (env.notes ?? []).entries()) {
      admit(n,'note','signer');
      if (n.rid !== origin.rid || n.i !== i+1 || n.prev !== digest(previous) ||
          n.signer !== next || n.recv_from !== party || n.in_hash !== output ||
          n.changed !== (n.in_hash !== n.out_hash) || seen.has(n.signer)) reject('broken_link');
      if (!(origin.iat-skew <= n.iat && n.iat <= now+skew)) reject('stale');
      seen.add(n.signer);
      previous=n; party=n.signer; next=n.out_aud; output=n.out_hash;
    }
    if (next !== receiver) reject('wrong_audience');
    if (seen.has(receiver)) reject('broken_link');
    if (output !== contentHash) reject('content_mismatch');
    if (party !== proof.sender) reject('wrong_sender');
    return 'accepted';
  }
  return (suite, v, context = {}) => {
    try {
      if (suite === 'objects') signed(v.object, v.typ, v.public_key, v.kid);
      else if (suite === 'lifecycle') lifecycle(v);
      else if (suite === 'messages' || suite === 'messages-signed-by-sender') return message(v,context);
      else throw new Error('unknown suite');
      return 'valid';
    } catch(e) {
      if (['malformed','bad_key','bad_signature','no_credential','key_reused','duplicate_envelope','no_envelope',
           'credential_mismatch','untrusted_org','untrusted_issuer','credential_expired','wrong_audience',
           'wrong_reply','stale','message_altered','trail_altered','no_origin','broken_link','content_mismatch',
           'wrong_sender'].includes(e.message)) return e.message;
      throw e; // Runtime defects are not protocol refusals.
    }
  };
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = resolve(process.argv[2] || resolve(dirname(fileURLToPath(import.meta.url)), '../v1'));
  const suites = ['objects','lifecycle','messages','messages-signed-by-sender'];
  const files = ['README.md','schemas.json',...suites.map(s=>s+'.json')];
  const inputs = Object.fromEntries(files.map(f => [f, createHash('sha256').update(readFileSync(resolve(root,f))).digest('hex')]));
  const run = checker(JSON.parse(readFileSync(resolve(root,'schemas.json'))).schemas);
  const rows = [];
  for (const suite of suites) {
    const context = JSON.parse(readFileSync(resolve(root,suite+'.json')));
    for (const v of context.vectors) {
      const actual = run(suite, v, context);
      rows.push({suite,id:v.id,expect:v.expect,actual,match:actual === v.expect});
    }
  }
  const counts = Object.fromEntries(suites.map(s => {
    const r = rows.filter(v=>v.suite===s);
    return [s,{total:r.length,matched:r.filter(v=>v.match).length,different:r.filter(v=>!v.match).length}];
  }));
  console.log(JSON.stringify({date:new Date().toISOString(),node:process.version,inputs,checker_sha256:createHash('sha256').update(readFileSync(fileURLToPath(import.meta.url))).digest('hex'),counts,rows},null,2));
  process.exitCode = rows.some(v=>!v.match) ? 1 : 0;
}
