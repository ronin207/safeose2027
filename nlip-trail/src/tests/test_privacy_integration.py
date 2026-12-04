"""Full-chain selective disclosure: confidentiality, refusal stage and receipts."""
import copy
import json

import pytest

from nlip_trail import core, privacy
from nlip_trail.agents import ActingService, ForwardingAgent, UserApp, scripted
from nlip_trail.privacy_extension import PrivacyExtension
from nlip_trail.login import Directory
from nlip_trail.testbed import build, ROLES

MARKERS = ("PRIVATE-A17-CONTEXT-20261122", "PRIVATE-B28-CONTEXT-20261122",
           "PRIVATE-C39-CONTEXT-20261122")
TEXT = (f"Order two boxes of paper.\nAssistant private context {MARKERS[0]}.\n"
        f"Go-between private context {MARKERS[1]}.\nService-only secret {MARKERS[2]}.")
POLICY = privacy.Policy(public=(0,), service="service@orgb",
                        contexts={"assistant@orga": (1,), "gobetween@orgb": (2,)})


def private_world():
    w = build(None, login=True)
    names = ["alice", "assistant", "gobetween", "service"]
    endpoints = {n: f"https://{n}.test/nlip" for n in names}
    rules = {org: {} for org in w.logins}
    for name in names:
        for role in ROLES[name]:
            rules[w.ids[name].id.partition("@")[2]].setdefault(role, []).append(w.ids[name].id)

    def extension(name, role):
        identity = w.ids[name]
        directory = Directory({org: org for org in w.logins}, w.loginnet.call)
        async def discover(dest, nonce):
            return await w.net.identity(name, dest, nonce)
        return PrivacyExtension(
            me=identity.id, role=role, key=identity.key, cred=identity.cred,
            trust=core.Trust({}, directory=directory, rules=copy.deepcopy(rules)), peers={},
            endpoints=endpoints, endpoint=endpoints[name], discover=discover,
            check_cancel=role == "service", kinds=["text"], enc_key=privacy.EncKey(),
            disclosure_policy=POLICY if role == "user" else None)

    w.alice = UserApp(w.ids["alice"], extension("alice", "user"), "assistant", endpoints,
                      poster=w.net.post)
    w.assistant = ForwardingAgent(w.ids["assistant"], extension("assistant", "agent"),
                                 "gobetween", endpoints, scripted("Please: {text}"), poster=w.net.post)
    w.gobetween = ForwardingAgent(w.ids["gobetween"], extension("gobetween", "agent"),
                                 "service", endpoints, scripted("Fulfil: {text}"), poster=w.net.post)
    w.service = ActingService(w.ids["service"], extension("service", "service"))
    for name in names[1:]:
        w.net.apps[name] = getattr(w, name).create_nlip_app()
    return w


async def test_exact_original_private_context_and_receipt_end_to_end():
    w = private_world()
    model_inputs = []
    for agent in [w.assistant, w.gobetween]:
        async def rewrite(text):
            model_inputs.append(text)
            return "Please " + text
        agent.rewrite = rewrite
    reply, report = await w.alice.ask(TEXT)
    assert report["selective_disclosure_verified"]
    assert report["service"] == "service@orgb"
    assert len(w.service.actions) == 1
    assert w.service.actions[0]["user_said"] == TEXT
    assert w.service.actions[0]["original_verified"]
    assert "A17" not in reply and "B28" not in reply and "C39" not in reply
    for name, marker in [("assistant", "A17"), ("gobetween", "B28")]:
        t = getattr(w, name).trail
        contexts = [t.local_context(sid) for sid in t._inbound]
        assert marker in json.dumps(contexts)
        other = "B28" if marker == "A17" else "A17"
        assert other not in json.dumps(contexts) and "C39" not in json.dumps(contexts)
    wire = json.dumps(w.net.log)
    # Three-character tags can occur by chance in random base64 signatures/boxes.
    # The full synthetic markers identify actual disclosure without that ambiguity.
    for secret in MARKERS:
        assert secret not in wire
        assert all(secret not in text for text in model_inputs)


@pytest.mark.parametrize("fault", ["wrong_key", "missing_box", "changed_public", "wrong_service"])
async def test_invalid_privacy_evidence_is_refused_before_action(fault):
    w = private_world()
    if fault == "wrong_key":
        original = w.service.trail.hello
        def bad_hello(nonce):
            doc = original(nonce)
            doc["encryption"] = privacy.EncKey().binding(w.service.trail.key,
                                                        w.service.trail.me, nonce)
            return doc
        w.service.trail.hello = bad_hello
    else:
        def corrupt(src, dst, body):
            if dst != "service":
                return body
            from nlip_sdk import NLIPMessage
            message = NLIPMessage(**body)
            envelope, bare = core.take_envelope(message)
            bundle = envelope["origin"]["privacy"]
            if fault == "missing_box":
                del bundle["boxes"]["service@orgb"]
            elif fault == "changed_public":
                bundle["public"][0]["text"] = "Order 100 laptops."
            else:
                bundle["origin"]["service"] = "gobetween@orgb"
            # The malicious adjacent forwarder can re-sign its own proof, not Alice's origin.
            envelope["proof"] = core.make_proof(w.ids[src].key, w.ids[src].id,
                                                w.ids[dst].id, bare, envelope)
            return core.put_envelope(bare, envelope).to_dict()
        w.net.on_request = corrupt
    with pytest.raises(Exception):
        await w.alice.ask(TEXT)
    assert not w.service.actions
    codes = [code for _, code in w.service.trail.refusals]
    assert ("stale_enc_key" in codes) if fault == "wrong_key" else ("bad_signature" in codes)


@pytest.mark.parametrize("fault", ["wrong_identity", "wrong_endpoint", "stale_nonce", "missing_key", "malformed_key"])
async def test_discovery_cannot_redirect_or_downgrade_disclosure(fault):
    w = private_world()
    original = w.alice.trail.discover
    async def altered(name, nonce):
        doc = await original(name, nonce)
        if name == "service":
            if fault == "missing_key":
                del doc["encryption"]
            elif fault == "malformed_key":
                doc["encryption"] = "not an object"
            elif fault == "stale_nonce":
                doc["encryption"] = w.service.trail.enc_key.binding(w.ids[name].key,
                                                                  w.ids[name].id, "x" * 20)
            else:
                body = {k: v for k, v in doc["hello"].items() if k not in ("v", "typ", "sig")}
                body["id" if fault == "wrong_identity" else "endpoint"] = "other@orgb"
                doc["hello"] = w.ids[name].key.sign("hello", body)
        return doc
    w.alice.trail.discover = altered
    with pytest.raises(Exception):
        await w.alice.ask(TEXT)
    assert not w.net.log and not w.service.actions
    expected = {'wrong_identity': 'credential_mismatch', 'wrong_endpoint': 'bad_hello',
                'stale_nonce': 'stale_enc_key', 'missing_key': 'encryption_discovery_failed',
                'malformed_key': 'malformed'}[fault]
    assert ('client_egress', expected) in w.alice.trail.refusals


async def test_privacy_request_cannot_pass_a_party_without_privacy_support():
    w = private_world()
    w.service.trail.supports_privacy = False
    with pytest.raises(Exception):
        await w.alice.ask(TEXT)
    assert not w.service.actions
    assert ("server_ingress", "privacy_not_supported") in w.service.trail.refusals


async def test_reply_without_disclosure_assertion_is_rejected_after_action():
    from nlip_sdk import NLIPMessage
    w = private_world()
    def remove(src, dst, body):
        if dst != "service":
            return body
        envelope, bare = core.take_envelope(NLIPMessage(**body))
        receipt = {k: v for k, v in envelope["receipt"].items()
                   if k not in ("v", "typ", "sig", "privacy_hash")}
        envelope["receipt"] = w.ids["service"].key.sign("receipt", receipt)
        proof = envelope["proof"]
        envelope["proof"] = core.make_proof(w.ids["service"].key, w.ids["service"].id,
                                            proof["aud"], bare, envelope, reply_to=proof["reply_to"])
        return core.put_envelope(bare, envelope).to_dict()
    w.net.on_response = remove
    with pytest.raises(Exception):
        await w.alice.ask(TEXT)
    assert len(w.service.actions) == 1
    assert ("client_ingress", "privacy_receipt_mismatch") in w.alice.trail.refusals
    assert not w.alice.trail.reports


async def test_same_private_request_replayed_is_rejected_before_second_action():
    w = private_world()
    await w.alice.ask(TEXT)
    original = w.net.sent("alice", "assistant")[0]["request"]
    response = await w.net.deliver("alice", "assistant", original)
    assert response.status_code == 403 and "replayed" in response.text
    assert len(w.service.actions) == 1


async def test_revoked_recipient_key_cannot_trigger_plaintext_fallback():
    w = private_world()
    w.alice.trail.trust.revoked.add(w.ids["service"].key.kid)
    with pytest.raises(Exception):
        await w.alice.ask(TEXT)
    assert not w.net.log and not w.service.actions
    assert ("client_egress", "credential_revoked") in w.alice.trail.refusals


async def test_cancelled_private_request_is_refused_before_decryption_and_action():
    w = private_world()
    rid = "cancel-private-request"
    await w.alice.cancel(rid)
    session = w.alice.client.session(w.alice.first_hop)
    w.alice.trail._rid_hint[session.id] = rid
    with pytest.raises(Exception):
        await w.alice.ask(TEXT)
    assert not w.service.actions and not w.service.trail._originals
    assert ("server_ingress", "request_cancelled") in w.service.trail.refusals


@pytest.mark.parametrize('fault,code,target', [
    ('missing_box', 'box_missing', 'assistant'),
    ('changed_public', 'opening_mismatch', 'assistant'),
    ('changed_original', 'original_mismatch', 'service'),
])
async def test_dishonest_app_valid_outer_reaches_inner_validation(fault, code, target):
    w = private_world()
    make = w.alice.trail._make_origin
    key = w.ids['alice'].key
    def unsigned(obj):
        return {k: v for k, v in obj.items() if k not in ('v', 'typ', 'sig')}
    def altered(event, bare, dest, now):
        outer, public = make(event, bare, dest, now)
        bundle = outer['privacy']
        if fault == 'missing_box':
            del bundle['boxes']['service@orgb']
        elif fault == 'changed_public':
            bundle['public'][0]['text'] = 'Order 100 laptops.\n'
        else:
            inner = bundle['origin']
            who = 'service@orgb'
            context = privacy._context(inner['rid'], inner['iss'], who, privacy.KIND_ORIGINAL)
            enc = w.service.trail.enc_key
            plain = privacy._open_box(bundle['boxes'][who], context, enc)
            original = unsigned(plain['original'])
            original['text'] = 'Different signed original.'
            plain['original'] = privacy._sign(key, privacy.T_ORIGINAL, original)
            bundle['boxes'][who] = privacy._seal_box(context, enc.pub, plain)
            body = unsigned(inner)
            body['boxes'][who] = core.digest(bundle['boxes'][who])
            bundle['origin'] = privacy._sign(key, privacy.T_ORIGIN, body)
        return key.sign('origin', unsigned(outer)), public
    w.alice.trail._make_origin = altered
    with pytest.raises(Exception):
        await w.alice.ask(TEXT)
    assert not w.service.actions
    assert ('server_ingress', code) in getattr(w, target).trail.refusals


async def test_local_context_consumer_runs_without_exposing_context_to_rewriter():
    w = private_world()
    consumed, forwarded = [], []
    async def consume(lines, session_id):
        consumed.append((session_id, lines))
    async def rewrite(text):
        forwarded.append(text)
        return text
    w.assistant.context_consumer = consume
    w.assistant.rewrite = rewrite
    await w.alice.ask(TEXT)
    assert len(consumed) == 1 and 'A17' in json.dumps(consumed)
    assert all(s not in json.dumps(consumed) for s in ('B28', 'C39'))
    assert all(s not in json.dumps(forwarded) for s in ('A17', 'B28', 'C39'))
