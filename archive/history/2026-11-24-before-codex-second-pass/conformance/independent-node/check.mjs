// Task 3.4. Codex implementation from v1 README and JSON only.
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
  return (suite, v) => {
    try {
      if (suite === 'objects') signed(v.object, v.typ, v.public_key, v.kid);
      else if (suite === 'lifecycle') lifecycle(v);
      else return 'not_implemented_missing_specification';
      return 'valid';
    } catch(e) {
      if (['malformed','bad_key','bad_signature','no_credential','key_reused'].includes(e.message)) return e.message;
      throw e; // Runtime defects are not protocol refusals.
    }
  };
}
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = resolve(process.argv[2] || resolve(dirname(fileURLToPath(import.meta.url)), '../v1'));
  const files = ['README.md','schemas.json','objects.json','lifecycle.json','messages.json'];
  const inputs = Object.fromEntries(files.map(f => [f, createHash('sha256').update(readFileSync(resolve(root,f))).digest('hex')]));
  const run = checker(JSON.parse(readFileSync(resolve(root,'schemas.json'))).schemas);
  const rows = [];
  for (const suite of ['objects','lifecycle','messages']) {
    for (const v of JSON.parse(readFileSync(resolve(root,suite+'.json'))).vectors) {
      const actual = run(suite, v);
      rows.push({suite,id:v.id,expect:v.expect,actual,match:actual === v.expect});
    }
  }
  const counts = Object.fromEntries(['objects','lifecycle','messages'].map(s => {
    const r = rows.filter(v=>v.suite===s);
    return [s,{total:r.length,matched:r.filter(v=>v.match).length,different:r.filter(v=>!v.match).length}];
  }));
  console.log(JSON.stringify({date:new Date().toISOString(),node:process.version,inputs,checker_sha256:createHash('sha256').update(readFileSync(fileURLToPath(import.meta.url))).digest('hex'),counts,rows},null,2));
  process.exitCode = rows.some(v=>!v.match) ? 1 : 0;
}
