"""Evaluation-only observations at real TLS endpoints; synthetic requests only.

Wrap the normal deployment entry point without changing the default application.
Capture post-TLS ingress/reply bodies and exact outgoing HTTP bodies. An optional
local callback records only the recipient's decrypted context before rewriting.
Never enable this probe on real private user traffic.
"""
import argparse
import base64
import json
from pathlib import Path

import httpx
from nlip_trail import core, deploy
from nlip_trail.agents import ActingService, ForwardingAgent


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('state', type=Path)
    parser.add_argument('name')
    parser.add_argument('--mode', default='privacy')
    parser.add_argument('--rewriter', default='scripted')
    parser.add_argument('--model', default='qwen3.5:9b')
    parser.add_argument('--strip-origin', action='store_true')
    args = parser.parse_args()
    root = args.state / args.name
    def record(file, value):
        with (root / file).open('a') as out:
            out.write(json.dumps(value) + '\n')
    def wire(direction, raw):
        record('wire-observation.jsonl', {'direction': direction, 'bytes': len(raw),
                                          'base64': base64.b64encode(raw).decode()})
    original_send = httpx.AsyncClient.send
    async def send(client, request, *a, **kw):
        capture = request.method == 'POST' and request.url.path.endswith('/nlip')
        if capture:
            wire('outgoing_request', request.content)
        reply = await original_send(client, request, *a, **kw)
        if capture:
            wire('incoming_reply', await reply.aread())
        return reply
    httpx.AsyncClient.send = send

    def wrap_creator(original):
        def create(server):
            if isinstance(server, ForwardingAgent):
                if hasattr(server.trail, 'local_context'):
                    async def consume(lines, sid):
                        record('context-observation.jsonl', {
                            'rid': server.trail._inbound[sid].origin['rid'], 'lines': lines})
                    server.context_consumer = consume
                rewrite = server.rewrite
                async def observe_rewrite(text):
                    outgoing = await rewrite(text)
                    record('model-observation.jsonl', {'received': text, 'sent': outgoing})
                    return outgoing
                server.rewrite = observe_rewrite
                if args.strip_origin:
                    post = server.client._post
                    async def strip(destination, message):
                        envelope, bare = core.take_envelope(message)
                        aud = envelope['proof']['aud']
                        envelope.pop('origin', None)
                        envelope['notes'] = []
                        envelope['proof'] = core.make_proof(server.trail.key, server.trail.me,
                                                           aud, bare, envelope)
                        return await post(destination, core.put_envelope(bare, envelope))
                    server.client._post = strip
            app = original(server)
            async def observed(scope, receive, send_reply):
                if scope['type'] != 'http' or not scope['path'].endswith('/nlip'):
                    return await app(scope, receive, send_reply)
                request_parts, reply_parts = [], []
                async def received():
                    event = await receive()
                    if event['type'] == 'http.request':
                        request_parts.append(event.get('body', b''))
                    return event
                async def sent(event):
                    if event['type'] == 'http.response.body':
                        reply_parts.append(event.get('body', b''))
                    await send_reply(event)
                try:
                    return await app(scope, received, sent)
                finally:
                    wire('incoming_request', b''.join(request_parts))
                    wire('outgoing_reply', b''.join(reply_parts))
            return observed
        return create
    ForwardingAgent.create_nlip_app = wrap_creator(ForwardingAgent.create_nlip_app)
    ActingService.create_nlip_app = wrap_creator(ActingService.create_nlip_app)
    deploy.serve(args.state, args.name, args.mode, args.rewriter, args.model, 'none')


if __name__ == '__main__':
    main()
