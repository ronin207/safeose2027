"""The baseline's disclosed logs are useful evidence, with explicit trust limits."""
import copy
import json
import subprocess
import sys

import pytest

from nlip_trail import core, wire
from nlip_trail.agents import scripted
from nlip_trail.misuse import ASK, EVIL
from nlip_trail.testbed import build
from nlip_trail.wire_audit import DOMAIN, read_records, verify_records


def inputs(world):
    return {"records": [r for party in world.wires.values() for r in party.audit.records],
            "anchors": {k: v.pub for k, v in world.anchors.items()},
            "credentials": {v.id: v.cred for v in world.ids.values()}}


@pytest.mark.parametrize("mode", ["wire+bind", "wire9421"])
async def test_durable_offline_evidence_after_expiry_in_new_process(tmp_path, mode):
    # The run uses a fixed old clock; offline verification uses no supplied clock,
    # network, signing key, or living server. Live expiry controls remain separate.
    world = build(mode, clock=lambda: 1000.0,
                  rewrites={"gobetween": scripted("{text} " + EVIL)})
    for name, party in world.wires.items():
        party.audit.directory = tmp_path / name
    await world.alice.ask(ASK)
    bundle = inputs(world)
    bundle["records"] = [r for name in world.wires for r in read_records(tmp_path / name)]
    path = tmp_path / "disclosed.json"
    path.write_text(json.dumps(bundle))
    result = subprocess.run([sys.executable, "-c",
        "import json,sys; from nlip_trail.wire_audit import verify_records; "
        "print(json.dumps(verify_records(**json.load(open(sys.argv[1])))))", str(path)],
        capture_output=True, text=True, check=True)
    report = json.loads(result.stdout)
    assert report["requests"] == 3
    changes = report["transformations"]
    widened = [row["signer"] for row in changes if EVIL not in row["received"] and EVIL in row["sent"]]
    assert widened == ["gobetween@orgb"]
    sent = world.net.sent("alice", "assistant")[0]
    world.wires["assistant"].clock = lambda: 2000.0
    with pytest.raises(core.Refused, match="stale"):
        await world.wires["assistant"].check_request(sent["headers"], wire.encode(sent["request"]))
    assert all((p.stat().st_mode & 0o777) == 0o600 for p in tmp_path.glob("*/*.json"))


@pytest.mark.parametrize("attack", ["body", "trace", "parent", "missing", "duplicate", "untrusted", "user_only"])
async def test_tampered_incomplete_or_untrusted_evidence_refused(attack):
    world = build("wire9421")
    await world.alice.ask(ASK)
    bundle = copy.deepcopy(inputs(world))
    outgoing = next(r for r in bundle["records"] if r["owner"] == "assistant@orga"
                    and r["entry"]["event"] == "request_sent")
    if attack == "body":
        outgoing["entry"]["body"] = core.b64e(b"{}")
    elif attack == "trace":
        outgoing["entry"]["headers"]["traceparent"] = "00-" + "1" * 32 + "-" + "2" * 16 + "-01"
    elif attack == "parent":
        outgoing["entry"]["parent_request_id"] = "not-a-retained-request"
        # Even a valid signer cannot point at nonexistent retained evidence.
        outgoing["sig"] = core.b64e(world.ids["assistant"].key._private.sign(
            DOMAIN + core.canon({k: v for k, v in outgoing.items() if k != "sig"})))
    elif attack == "missing":
        bundle["records"].remove(outgoing)
    elif attack == "duplicate":
        bundle["records"].append(outgoing)
    elif attack == "untrusted":
        bundle["anchors"]["orga"] = core.Key().pub
    elif attack == "user_only":
        bundle["records"] = [r for r in bundle["records"] if r["owner"] == "alice@orga"]
    with pytest.raises(core.Refused):
        verify_records(**bundle)


async def test_trace_propagated_and_token_fields_logged():
    world = build("wire9421")
    await world.alice.ask(ASK)
    sent = [entry for entry in world.net.log if entry["src"] != "mallory"]
    assert len({entry["headers"]["traceparent"].split("-")[1] for entry in sent}) == 1
    assert len({entry["headers"]["traceparent"].split("-")[2] for entry in sent}) == 3
    issuance = [r["entry"] for server in world.logins.values() for r in server.token_audit.records]
    redemption = [r["entry"] for party in world.wires.values() for r in party.audit.records
                  if r["entry"]["event"] == "token_redemption"]
    assert len(issuance) == len(redemption) == 3
    for entry in issuance + redemption:
        assert {"sub", "aud", "azp", "jti", "client_id", "jkt"} <= set(entry)
        assert entry["azp"] == entry["client_id"] and entry["jkt"]


async def test_expected_root_cannot_be_substituted():
    world = build("wire9421")
    await world.alice.ask(ASK)
    with pytest.raises(core.Refused, match="expected request absent"):
        verify_records(**inputs(world), expected_request_id="another-transaction")


async def test_network_can_alter_unsigned_trace_but_cannot_forge_matched_audit():
    world = build("wire9421")
    original = world.net.deliver

    async def changed(src, dst, body, headers=None):
        headers = dict(headers or {})
        if src == "alice":
            headers["traceparent"] = "00-" + "1" * 32 + "-" + "2" * 16 + "-01"
        return await original(src, dst, body, headers)

    world.net.deliver = changed
    await world.alice.ask(ASK)
    assert len(world.service.actions) == 1  # trace metadata is not an authorization rule
    with pytest.raises(core.Refused, match="audit_incomplete"):
        verify_records(**inputs(world))


async def test_issuer_log_checked_against_independent_anchor():
    from nlip_trail.wire_audit import verify_issuance_records
    world = build("wire9421")
    await world.alice.ask(ASK)
    records = [r for server in world.logins.values() for r in server.token_audit.records]
    anchors = {org: key.pub for org, key in world.anchors.items()}
    assert verify_issuance_records(records, anchors=anchors)["issuances"] == 3
    with pytest.raises(core.Refused):
        verify_issuance_records(records, anchors={**anchors, "orga": core.Key().pub})
    tampered = copy.deepcopy(records)
    tampered[0]["entry"]["aud"] = "mallory@orgb"
    with pytest.raises(core.Refused, match="bad_signature"):
        verify_issuance_records(tampered, anchors=anchors)


async def test_external_auditor_rules_cannot_be_chosen_by_evidence():
    world = build("wire9421")
    await world.alice.ask(ASK)
    rules = copy.deepcopy(world.wires["alice"].rules)
    rules["orga"]["senders"].remove("assistant@orga")
    with pytest.raises(core.Refused, match="not_permitted"):
        verify_records(**inputs(world), rules=rules)


async def test_requested_issuance_evidence_must_match_redeemed_tokens():
    world = build("wire9421")
    await world.alice.ask(ASK)
    records = [r for issuer in world.logins.values() for r in issuer.token_audit.records]
    assert verify_records(**inputs(world), issuances=records)["verified"]
    with pytest.raises(core.Refused, match="matching issuance absent"):
        verify_records(**inputs(world), issuances=[])
