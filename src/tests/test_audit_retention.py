"""Normal hooks retain evidence; retention errors do not masquerade as refusals."""
import json
import stat

import pytest

from nlip_trail.audit_store import AuditStore
from nlip_trail import core
from nlip_trail.testbed import build
from test_privacy_integration import private_world, TEXT, MARKERS


def attach(world, directory, plan=2):
    for name in ("alice", "assistant", "gobetween", "service"):
        getattr(world, name).trail.audit_sink = AuditStore(directory / name, plan=plan)


def records(path):
    return [json.loads(p.read_text()) for p in path.glob("*.json") if ".private." not in p.name]


async def test_hooks_persist_signed_receipt_status_and_exact_forwarded_content(tmp_path):
    world = build("full", login=True)
    attach(world, tmp_path)
    _, report = await world.alice.ask("Order two boxes of paper.")
    assert report["audit_saved"]
    user, service = records(tmp_path / "alice")[0], records(tmp_path / "service")[0]
    assert user["receipt"] == service["receipt"]
    assert service["cancellation_required"]
    assert {s["subject"] for s in service["statuses"]} >= {c["kid"] for c in service["creds"]}
    assert any(s["state"] == "live" for s in service["statuses"])
    for name in ("assistant", "gobetween"):
        disclosure = records(tmp_path / name)[0]["contents"][0]
        assert disclosure["by"] == world.ids[name].id
        assert disclosure["in"] != disclosure["out"]
    for path in tmp_path.rglob("*.json"):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


async def test_failed_initial_persistence_prevents_execution(tmp_path):
    world = build("full", login=True)
    attach(world, tmp_path)
    def fail(event, payload):
        raise OSError("disk full")
    world.service.trail.audit_sink = fail
    with pytest.raises(Exception):
        await world.alice.ask("Order paper.")
    assert not world.service.actions
    assert ("server_ingress", "audit_unavailable") in world.service.trail.refusals
    # A failed write has not consumed an otherwise valid one-time request.
    request = world.net.sent("gobetween", "service")[-1]["request"]
    world.service.trail.audit_sink = AuditStore(tmp_path / "service", plan=2)
    retry = await world.net.deliver("gobetween", "service", request)
    assert retry.status_code == 200 and len(world.service.actions) == 1


async def test_failed_receipt_persistence_keeps_incomplete_record_and_verified_reply(tmp_path):
    world = build("full", login=True)
    attach(world, tmp_path)
    sink = world.service.trail.audit_sink
    def partial(event, payload):
        if event == "service_replied":
            raise OSError("disk full after action")
        sink(event, payload)
    world.service.trail.audit_sink = partial
    _, report = await world.alice.ask("Order paper.")
    assert report["audit_saved"] and len(world.service.actions) == 1
    assert records(tmp_path / "service")[0]["receipt"] is None
    assert records(tmp_path / "alice")[0]["receipt"] is not None
    assert world.service.trail.audit_errors


async def test_user_write_failure_is_reported_without_claiming_action_refused(tmp_path):
    world = build("full", login=True)
    attach(world, tmp_path)
    def fail(event, payload):
        raise OSError("disk full")
    world.alice.trail.audit_sink = fail
    _, report = await world.alice.ask("Order paper.")
    assert not report["audit_saved"] and len(world.service.actions) == 1


async def test_privacy_artifacts_keep_private_openings_separate(tmp_path):
    world = private_world()
    attach(world, tmp_path)
    await world.alice.ask(TEXT)
    for path in tmp_path.rglob("*.json"):
        if ".private." not in path.name:
            assert all(secret not in path.read_text() for secret in MARKERS)
    private = list((tmp_path / "service").glob("*.private.json"))
    assert len(private) == 1
    assert json.loads(private[0].read_text())["original"]["text"] == TEXT
    for name, own, other in (("assistant", MARKERS[0], MARKERS[1]),
                             ("gobetween", MARKERS[1], MARKERS[0])):
        text = next((tmp_path / name).glob("*.private.json")).read_text()
        assert own in text and other not in text and MARKERS[2] not in text


async def test_forgetting_session_does_not_remove_saved_evidence(tmp_path):
    world = build("full", login=True)
    attach(world, tmp_path)
    await world.alice.ask("Order paper.")
    before = records(tmp_path / "service")
    for sid in list(world.service.trail._inbound):
        world.service.trail.forget(sid)
    assert records(tmp_path / "service") == before


@pytest.mark.parametrize("fault,reason", [("revoked", "credential_revoked"),
                                        ("expired", "credential_expired"),
                                        ("unavailable", "status_unavailable")])
async def test_service_credential_is_checked_before_action(fault, reason):
    world = build("full", login=True)
    await world.alice.ask("Order paper.")  # establish a session/discovery first
    service = world.service.trail
    directory = service.trust.directory
    directory._states.clear()
    if fault == "revoked":
        world.logins["orgb"].revoke(service.key.kid)
    elif fault == "expired":
        credential = dict(service.cred)
        credential.pop("sig")
        credential.pop("v")
        credential.pop("typ")
        credential.update(iat=service.clock() - 120, exp=service.clock() - 1)
        service.cred = world.logins["orgb"].key.sign("cred", credential)
    else:
        original = directory.call
        async def unavailable(address, op, payload):
            if op == "status" and payload["subject"] == service.key.kid:
                raise OSError("service credential status unavailable")
            return await original(address, op, payload)
        directory.call = unavailable
    with pytest.raises(Exception):
        await world.alice.ask("Order another box.")
    assert len(world.service.actions) == 1
    assert ("server_ingress", reason) in service.refusals


async def test_request_id_collision_cannot_overwrite_evidence_after_cache_reset(tmp_path):
    world = build("full", login=True)
    # Service-only retention exposes a collision at the service, independent of
    # whether an upstream party also retained it. Restart replay state is empty.
    sink = AuditStore(tmp_path, plan=2)
    world.service.trail.audit_sink = sink
    _, report = await world.alice.ask("Order paper.")
    path = sink.path(report["rid"])
    before = path.read_bytes()
    for name in ("assistant", "gobetween", "service"):
        getattr(world, name).trail._rid = core.SeenOnce()
        getattr(world, name).trail._forwarded.clear()
    session = world.alice.client.session(world.alice.first_hop)
    world.alice.trail._rid_hint[session.id] = report["rid"]
    with pytest.raises(Exception):
        await world.alice.ask("A different request with the same identifier.")
    assert len(world.service.actions) == 1 and path.read_bytes() == before
    assert ("server_ingress", "audit_unavailable") in world.service.trail.refusals


async def test_receipt_cannot_replace_another_or_already_completed_record(tmp_path):
    world = build("full", login=True)
    attach(world, tmp_path)
    _, report = await world.alice.ask("Order paper.")
    sink = world.service.trail.audit_sink
    path = sink.path(report["rid"])
    before = path.read_bytes()
    record = json.loads(before)
    with pytest.raises(ValueError, match="receipt does not complete"):
        sink("service_replied", {"rid": report["rid"], "receipt": record["receipt"],
                                 "result": record["contents"][0]["out"]})
    assert path.read_bytes() == before


async def test_self_credential_check_does_not_require_self_in_foreign_role_rules():
    world = build("full", login=True)
    world.service.trail.trust.rules["orgb"]["services"].clear()
    await world.alice.ask("Order paper.")
    assert len(world.service.actions) == 1


async def test_long_handler_retains_signed_ingress_checks_for_later_audit(tmp_path):
    from nlip_trail.audit import verify_record
    now = [1_800_000_000.0]
    world = build("full", login=True, clock=lambda: now[0])
    attach(world, tmp_path)
    original = world.service.handle
    async def slow(message, session):
        now[0] += 120  # deterministic duration; no sleep and no past audit clock
        return await original(message, session)
    world.service.handle = slow
    await world.alice.ask("Order paper.")
    record = records(tmp_path / "service")[0]
    assert record["receipt"]["iat"] - record["acceptance"]["iat"] == 120
    options = {"anchors": {org: key.pub for org, key in world.anchors.items()},
               "rules": world.alice.trail.trust.rules, "require_cancellation": True,
               "require_acceptance": True}
    assert verify_record(record, **options)["accepted"]
    record["acceptance"] = None
    assert not verify_record(record, **options)["accepted"]
