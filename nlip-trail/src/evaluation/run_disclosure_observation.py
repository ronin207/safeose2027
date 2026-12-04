"""Predictions written before this observation campaign, 21 November 2026.

Full-mode positive controls expose all random markers at each forwarding endpoint.
Privacy hides markers in received/onward/reply HTTP bodies and model text; each
local non-model callback records exactly its own line. The service verifies all
original lines before acting on public forwarded text. Full-policy receivers reject
an authenticated, re-signed hop-only downgrade before action. Actual legacy and
unsupported deployments refuse private requests without plaintext fallback.
These expected outcomes test the implementation, not novelty or general secrecy.
"""
import argparse
import asyncio
import base64
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys
import time

import httpx
from run_capabilities import CapabilityCast, ROOT, observe
from nlip_trail import deploy


class ObservedCast(CapabilityCast):
    def __init__(self, mode, *, server_modes=None, strip_origin=None, **kw):
        self.server_modes = server_modes or {}
        self.strip_origin = strip_origin
        super().__init__(mode, **kw)

    def start(self, name, *args):
        if args[0] != 'serve':
            return super().start(name, *args)
        tail = list(args[3:])
        if name in self.server_modes:
            tail[tail.index('--mode') + 1] = self.server_modes[name]
        if name == self.strip_origin:
            tail.append('--strip-origin')
        with (self.state / 'logs' / f'{name}.log').open('ab') as log:
            self.procs[name] = subprocess.Popen(
                [sys.executable, str(ROOT / 'src/evaluation/observe_capability_server.py'),
                 str(self.state), name, *tail], stdout=log, stderr=log, start_new_session=True)


def read_rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def appearances(raw, marker):
    forms = [marker.encode(), json.dumps(marker)[1:-1].encode(), base64.b64encode(marker.encode())]
    return any(form in raw for form in forms)


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--model')
    args = parser.parse_args()
    markers = [secrets.token_hex(18) for _ in range(3)]
    text = ('Order two boxes of paper.\nAssistant context ' + markers[0]
            + '.\nGo-between context ' + markers[1] + '.\nService-only ' + markers[2] + '.')
    result = {'date': time.strftime('%Y-%m-%d'), 'markers': markers, 'rows': [], 'observations': [],
              'failures': [], 'complete': False,
              'source_sha256': {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
                               for folder in ('src/nlip_trail', 'src/evaluation')
                               for p in (ROOT/folder).rglob('*.py')}}
    path = ROOT/'results/disclosure_observation.json'
    md = ROOT/'results/disclosure_observation.md'
    def save():
        path.write_text(json.dumps(result, indent=2))
    def expect(value, message):
        if not value:
            result['failures'].append(message)
    md.write_text('# Deployed disclosure observation\n\nRUNNING; not completion evidence.\n')
    save()
    try:
        for model in ([None, args.model] if args.model else [None]):
            for mode in ('full', 'privacy'):
                cast = ObservedCast(mode, model=model)
                try:
                    for _ in range(2):
                        row = await observe(cast, text)
                        row.update(case='endpoint observation', mode=mode, model=model)
                        result['rows'].append(row)
                        expect(row['ok'] and len(row['actions']) == 1, f'{mode}/{model} honest action')
                        if row['ok']:
                            expect(row['actions'][0]['user_said'] == text, 'exact original differs')
                            if mode == 'privacy':
                                expect(row['report'].get('selective_disclosure_verified'), 'missing service attestation')
                                expect(row['actions'][0].get('original_verified'), 'service did not verify original')
                    # Stop only after requests finish so buffered ASGI observation files are complete.
                finally:
                    cast.stop()
                for i,name in enumerate(('assistant','gobetween')):
                    base = cast.state/name
                    wire = read_rows(base/'wire-observation.jsonl')
                    context = read_rows(base/'context-observation.jsonl')
                    rewrite = read_rows(base/'model-observation.jsonl')
                    directions = {r['direction'] for r in wire}
                    expect(directions == {'incoming_request','outgoing_request','incoming_reply','outgoing_reply'},
                           f'{mode}/{model}/{name} missing observation direction')
                    for direction in directions:
                        captured = b'\n'.join(base64.b64decode(r['base64']) for r in wire if r['direction']==direction)
                        found = [appearances(captured,m) for m in markers]
                        expect(all(found) if mode=='full' else not any(found),
                               f'{mode}/{model}/{name}/{direction} marker expectation')
                    if mode=='privacy':
                        encoded=json.dumps(context).encode()
                        expect(len(context)==2 and appearances(encoded, markers[i]), f'{name} local context missing')
                        expect(not any(appearances(encoded,m) for j,m in enumerate(markers) if j!=i), f'{name} wrong context')
                        expect(len(rewrite)==2 and not any(appearances(json.dumps(rewrite).encode(),m) for m in markers),
                               f'{name} model text leak')
                    result['observations'].append({'mode':mode,'model':model,'agent':name,
                                                   'state':str(cast.state),'wire':wire,'context':context,'rewrite':rewrite})
                    save()
        for replacement in ('full','shipped'):
            cast=ObservedCast('privacy',server_modes={'gobetween':replacement})
            try:
                row=await observe(cast,text);row.update(case='unsupported privacy peer',peer_mode=replacement)
                result['rows'].append(row)
                expect(not row['ok'] and not row['actions'] and 'encryption_discovery_failed' in row.get('error',''),
                       f'privacy unsupported {replacement} not refused')
                for name in ('assistant','gobetween'):
                    captured=json.dumps(read_rows(cast.state/name/'wire-observation.jsonl')).encode()
                    # No NLIP request should leave Alice when required key discovery fails.
                    expect(not read_rows(cast.state/name/'wire-observation.jsonl'), f'plaintext dispatch to {replacement}')
            finally:
                cast.stop()
            save()
        cast=ObservedCast('compat',adopters=list(deploy.CAST),policy='full',strip_origin='gobetween')
        try:
            row=await observe(cast,text);row.update(case='resigned origin stripping')
            result['rows'].append(row)
            expect(not row['ok'] and not row['actions'] and 'full_required' in row.get('error',''), 'receiver downgrade accepted')
            async with httpx.AsyncClient(verify=cast.tls) as client:
                for name in ('assistant','gobetween','service'):
                    url=cast.config['entities'][name]['endpoint'].replace('/nlip','/legacy/nlip')
                    response=await client.post(url,json={'format':'text','subformat':'english','content':'Order paper.'})
                    result['rows'].append({'case':'full legacy route','agent':name,'status':response.status_code})
                    expect(response.status_code==404, f'{name} full legacy route open')
            expect(not cast.actions(),'legacy action occurred')
        finally:
            cast.stop()
        result['complete']=True
    except BaseException as error:
        result['failures'].append(f'{type(error).__name__}: {error}')
        raise
    finally:
        save()
        md.write_text('# Deployed disclosure observation\n\n'
            + ('PASS' if result['complete'] and not result['failures'] else 'FAILED or incomplete')
            + '\n\nSynthetic random markers; verified TLS and separate servers. Positive full-mode controls, '
            'raw endpoint request/onward/reply bodies, local context callbacks and model text are retained in JSON. '
            'This observes local non-model code receiving and recording its configured lines; it does not show '
            'that the agent needs them or uses them well. Authorized recipients can disclose their own context. '
            'The service attests verification before acting on forwarded public text; no proof of decryption is claimed.\n')
    if result['failures']:
        raise SystemExit(1)


if __name__=='__main__':
    asyncio.run(main())
