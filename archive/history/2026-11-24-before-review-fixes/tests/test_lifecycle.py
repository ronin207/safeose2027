"""Third plan, tasks 3.1 to 3.3, in one process: the real cast and login servers,
an attacker-controlled network, a clock the test moves.

Serves plan.md tasks 3.1 (enrolment), 3.2 (renewal, rotation, expiry) and 3.3
(recovery). The networked runs over TLS are in tests/test_lifecycle_network.py.

Matrix. Rows are the signed or secret objects; columns are what was tried.
"-" means the cell does not exist for that object.

| Object            | honest | old one replayed        | other identity       | forged / wrong key | expired        | two at once          | after revocation    |
| ---               | ---    | ---                     | ---                  | ---                | ---            | ---                  | ---                 |
| enrolment code    | issued | code_used               | code_wrong_identity  | code_unknown       | code_expired   | one issued, one code_used | -               |
| enrol request     | issued | code_used               | not_permitted (other organisation) | bad_signature, bad_key | stale | already_enrolled (two codes, one name) | key_reused, recovery_required |
| renew request     | issued | replayed                | no_credential        | bad_signature      | credential_expired, stale | -         | credential_revoked  |
| rotate request    | issued | credential_revoked      | no_credential        | bad_signature (either half), malformed (halves disagree) | credential_expired | key_reused | credential_revoked |
| old key, on the wire | -   | credential_revoked after the remembered answer is gone (accepted before: the stated delay) | - | - | - | - | credential_revoked |
| recovery          | new key works | old enrolment/renew/rotate requests all refused | not_permitted | no agent-callable operation | - | - | old key stays refused |
| OLDER code after a NEWER event | - | an unused recovery or enrolment code after a later recovery, revocation or redemption: code_used | - | - | - | - | - |

Promises that are not refusals:
| a new credential puts the agent on nobody's list                   | not_permitted in the role, rules files unchanged |
| renewal does not bring back withdrawn trust                        | untrusted_org |
| a request already seen stays refused after the receiver's recovery | replayed |
| a cancelled request stays cancelled after the user's recovery      | cancelled |

Not tested here: a login server's own key (policy 6, not built); binding an
enrolment code to the agent's host (the code is a bearer secret for ten minutes).
"""

import copy
import threading

import pytest

from nlip_trail import core
from nlip_trail.core import Key, Refused
from nlip_trail.lifecycle import (Lifecycle, MemoryStore, enrol_request, renew_request,
                                  rotate_request)
from nlip_trail.login import rid_subject
from nlip_trail.misuse import ASK, try_ask
from nlip_trail.testbed import build


class Clock:
    def __init__(self) -> None:
        self.now = 1_800_000_000.0

    def __call__(self) -> float:
        return self.now


def setup(**options):
    clock = Clock()
    world = build("full", login=True, clock=clock, **options)
    cycles = {org: Lifecycle(org, world.anchors[org], MemoryStore(world.logins[org]),
                             clock=clock) for org in world.logins}
    return world, clock, cycles


def install(world, name: str, key: Key, cred: dict) -> None:
    """The agent starts using a key and credential (in the networked run: its files)."""
    world.ids[name].key, world.ids[name].cred = key, cred
    trail = getattr(world, name).trail
    trail.key, trail.cred = key, cred


def codes(world) -> set[str]:
    return {code for _, _, code in world.refusals()}


def refusal(call, *args) -> str:
    with pytest.raises(Refused) as caught:
        call(*args)
    return caught.value.code


def forget(world, name: str) -> None:
    """Make an identity one the login server has never seen."""
    org = world.ids[name].id.partition("@")[2]
    del world.logins[org].creds[world.ids[name].key.kid]


# ---------------------------------------------------------------- 3.1 enrolment

async def test_a_new_agent_joins_with_a_code_and_no_key_copied_by_hand() -> None:
    world, clock, cycles = setup()
    forget(world, "assistant")
    ok, _ = await try_ask(world)
    assert not ok  # an agent the login server has never seen cannot take part
    assert "status_unavailable" in codes(world)  # its key's status is "unknown", not "good"
    key = Key()  # made by the agent; the private key goes nowhere
    code = cycles["orga"].issue_code("assistant@orga")
    cred = cycles["orga"].enrol(enrol_request(key, "assistant@orga", code, now=clock()))
    assert cred["sub"] == "assistant@orga" and cred["kid"] == key.kid
    install(world, "assistant", key, cred)
    clock.now += 11  # the remembered "unknown" answer is gone
    ok, result = await try_ask(world, "Also add one stapler.")
    assert ok, result
    assert len(world.service.actions) == 1


def test_enrolment_refusals() -> None:
    world, clock, cycles = setup()
    forget(world, "assistant")
    orga, key = cycles["orga"], Key()
    make = lambda code, k=key, who="assistant@orga", at=None: enrol_request(  # noqa: E731
        k, who, code, now=clock() if at is None else at)

    assert refusal(orga.enrol, make("never-issued")) == "code_unknown"
    code = orga.issue_code("assistant@orga")
    assert refusal(orga.enrol, make(code, who="gobetween@orgb")) == "not_permitted"
    forget(world, "alice")
    assert refusal(orga.enrol, make(code, who="alice@orga")) == "code_wrong_identity"
    assert refusal(orga.enrol, make(code, at=clock() - 61)) == "stale"

    forged = make(code)
    forged["sig"] = Key().sign("enrol", {k: v for k, v in forged.items()
                                         if k not in ("v", "typ", "sig")})["sig"]
    assert refusal(orga.enrol, forged) == "bad_signature"  # signed by some other key
    mismatched = make(code)
    mismatched["pub"] = Key().pub
    assert refusal(orga.enrol, mismatched) == "bad_key"
    extra = {**make(code), "role": "service"}
    assert refusal(orga.enrol, extra) == "malformed"

    # None of the refused attempts used the code up.
    good = make(code)
    assert orga.enrol(copy.deepcopy(good))["kid"] == key.kid
    assert refusal(orga.enrol, good) == "code_used"                # the same request again
    assert refusal(orga.enrol, make(code, k=Key())) == "code_used"  # the code with another key


def test_expired_code_is_refused_at_its_boundary() -> None:
    world, clock, cycles = setup()
    forget(world, "assistant")
    code = cycles["orga"].issue_code("assistant@orga")
    clock.now += 600  # policy 1: ten minutes
    assert refusal(cycles["orga"].enrol,
                   enrol_request(Key(), "assistant@orga", code, now=clock())) == "code_expired"
    code = cycles["orga"].issue_code("assistant@orga")
    clock.now += 599.9
    assert cycles["orga"].enrol(enrol_request(Key(), "assistant@orga", code, now=clock()))


def test_two_redemptions_at_once_issue_one_credential() -> None:
    for _ in range(20):
        world, clock, cycles = setup()
        forget(world, "assistant")
        orga = cycles["orga"]
        code = orga.issue_code("assistant@orga")
        requests = [enrol_request(Key(), "assistant@orga", code, now=clock()) for _ in range(8)]
        results: list[str] = []
        start = threading.Barrier(len(requests))

        def redeem(request: dict) -> None:
            start.wait()
            try:
                orga.enrol(request)
                results.append("issued")
            except Refused as error:
                results.append(error.code)

        threads = [threading.Thread(target=redeem, args=(r,)) for r in requests]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert results.count("issued") == 1, results
        assert set(results) <= {"issued", "code_used", "already_enrolled"}
        assert len(orga.store.good_kids("assistant@orga")) == 1


def test_two_codes_for_one_name_never_give_two_live_keys() -> None:
    world, clock, cycles = setup()
    forget(world, "assistant")
    orga = cycles["orga"]
    first, second = orga.issue_code("assistant@orga"), orga.issue_code("assistant@orga")
    orga.enrol(enrol_request(Key(), "assistant@orga", first, now=clock()))
    # Using one code ends every other code for the name.
    assert refusal(orga.enrol, enrol_request(Key(), "assistant@orga", second,
                                             now=clock())) == "code_used"
    third = orga.issue_code("assistant@orga")  # issued while a key is live
    assert refusal(orga.enrol, enrol_request(Key(), "assistant@orga", third,
                                             now=clock())) == "already_enrolled"


async def test_a_new_credential_puts_the_agent_on_nobodys_list() -> None:
    world, clock, cycles = setup()
    before = {name: copy.deepcopy(getattr(world, name).trail.trust.rules)
              for name in world.parties()}
    key = Key()
    code = cycles["orga"].issue_code("newcomer@orga")
    cred = cycles["orga"].enrol(enrol_request(key, "newcomer@orga", code, now=clock()))
    assert before == {name: getattr(world, name).trail.trust.rules for name in world.parties()}
    trust = world.service.trail.trust
    await trust.directory.refresh([("orga", key.kid)])
    creds = {key.kid: cred}
    assert trust.resolve("newcomer@orga", key.kid, creds, clock())  # the credential is valid
    for role in ("user", "sender", "forwarder", "service", "peer"):
        with pytest.raises(Refused, match="not_permitted"):
            trust.resolve("newcomer@orga", key.kid, creds, clock(), role)


# ---------------------------------------------------------------- 3.2 renewal

async def test_agent_keeps_working_after_renewal_and_the_old_credential_expires_as_stated() -> None:
    world, clock, cycles = setup()
    old = world.ids["assistant"].cred
    clock.now += 80_000  # most of the one-day lifetime has gone
    key = world.ids["assistant"].key
    renewed = cycles["orga"].renew(renew_request(key, "assistant@orga", now=clock()))
    assert renewed["kid"] == old["kid"] and renewed["pub"] == old["pub"]
    assert renewed["exp"] == clock() + 86400.0 and renewed["exp"] > old["exp"]
    for name in ("alice", "gobetween", "service"):  # the others renew in time as well
        org = world.ids[name].id.partition("@")[2]
        install(world, name, world.ids[name].key, cycles[org].renew(
            renew_request(world.ids[name].key, world.ids[name].id, now=clock())))
    clock.now += 7_000  # past the old credential's expiry
    assert clock() > old["exp"]
    ok, _ = await try_ask(world)
    assert not ok and "credential_expired" in codes(world)  # still presenting the old one
    install(world, "assistant", key, renewed)
    ok, result = await try_ask(world, "Also add one stapler.")
    assert ok, result


def test_renewal_refusals() -> None:
    world, clock, cycles = setup()
    orga = cycles["orga"]
    key, other = world.ids["assistant"].key, world.ids["alice"].key
    request = renew_request(key, "assistant@orga", now=clock())
    assert orga.renew(copy.deepcopy(request))
    assert refusal(orga.renew, request) == "replayed"
    assert refusal(orga.renew, renew_request(key, "assistant@orga",
                                             now=clock() - 61)) == "stale"
    assert refusal(orga.renew, renew_request(other, "assistant@orga",
                                             now=clock())) == "no_credential"
    forged = renew_request(key, "assistant@orga", now=clock())
    forged["sig"] = other.sign("renew", {k: v for k, v in forged.items()
                                         if k not in ("v", "typ", "sig")})["sig"]
    assert refusal(orga.renew, forged) == "bad_signature"
    assert refusal(cycles["orgb"].renew, renew_request(key, "assistant@orga",
                                                       now=clock())) == "not_permitted"
    world.logins["orga"].revoke(key.kid)
    assert refusal(orga.renew, renew_request(key, "assistant@orga",
                                             now=clock())) == "credential_revoked"


def test_an_expired_credential_is_not_renewed() -> None:
    world, clock, cycles = setup()
    key, exp = world.ids["assistant"].key, world.ids["assistant"].cred["exp"]
    clock.now = exp - 0.001
    assert cycles["orga"].renew(renew_request(key, "assistant@orga", now=clock()))
    world, clock, cycles = setup()
    key, exp = world.ids["assistant"].key, world.ids["assistant"].cred["exp"]
    clock.now = exp
    assert refusal(cycles["orga"].renew, renew_request(key, "assistant@orga",
                                                       now=clock())) == "credential_expired"


async def test_renewal_does_not_bring_back_withdrawn_trust() -> None:
    world, clock, cycles = setup()
    world.service.trail.trust.withdraw("orga")
    rules = copy.deepcopy(world.service.trail.trust.rules)
    for name in ("alice", "assistant"):
        key = world.ids[name].key
        install(world, name, key, cycles["orga"].renew(
            renew_request(key, world.ids[name].id, now=clock())))
    assert world.service.trail.trust.rules == rules
    ok, _ = await try_ask(world)
    assert not ok and world.service.actions == []
    assert ("service", "server_ingress", "untrusted_org") in world.refusals()


# ---------------------------------------------------------------- 3.2 rotation

async def rotate(world, clock, cycles, name: str) -> tuple[Key, Key, dict]:
    org = world.ids[name].id.partition("@")[2]
    old, new = world.ids[name].key, Key()
    cred = cycles[org].rotate(rotate_request(old, new, world.ids[name].id, now=clock()))
    return old, new, cred


@pytest.mark.parametrize("name", ["alice", "assistant", "gobetween", "service"])
async def test_rotated_key_works_and_the_old_one_stops(name: str) -> None:
    world, clock, cycles = setup()
    await world.alice.ask(ASK)  # every receiver now remembers the old key as good
    old, new, cred = await rotate(world, clock, cycles, name)
    org = world.ids[name].id.partition("@")[2]
    assert cycles[org].store.key(old.kid)["reason"] == "rotated"
    assert cycles[org].store.good_kids(world.ids[name].id) == [new.kid]

    # The agent has not switched yet: a request signed with the old key, in flight.
    # While receivers still remember "good" (10 seconds) it is accepted: the stated delay.
    ok, _ = await try_ask(world, "Also add one stapler.")
    assert ok and len(world.service.actions) == 2
    clock.now += 11
    ok, _ = await try_ask(world, "And one hole punch.")
    assert not ok and len(world.service.actions) == 2
    assert "credential_revoked" in codes(world)

    install(world, name, new, cred)
    ok, result = await try_ask(world, "And one hole punch.")  # sent again with the new key
    assert ok, result
    assert len(world.service.actions) == 3


async def test_in_flight_request_signed_with_the_old_key_is_refused_once_status_is_fresh() -> None:
    """Policy 3: no grace period by signing time. With no remembered answer the
    refusal is immediate."""
    world, clock, cycles = setup()
    old, new, cred = await rotate(world, clock, cycles, "gobetween")
    ok, _ = await try_ask(world)  # nobody had asked about the old key before
    assert not ok and world.service.actions == []
    # Observed: the refusal comes even earlier than the service. The assistant asks
    # the go-between who it is before sending, sees a revoked key and sends nothing.
    assert ("assistant", "client_egress", "credential_revoked") in world.refusals()
    assert world.net.sent("assistant", "gobetween") == []


def test_rotation_refusals() -> None:
    world, clock, cycles = setup()
    orga = cycles["orga"]
    old, alice = world.ids["assistant"].key, world.ids["alice"].key
    who = "assistant@orga"

    request = rotate_request(old, Key(), who, now=clock())
    wrong_new = copy.deepcopy(request)
    wrong_new["new"]["sig"] = request["sig"]
    wrong_new = old.sign("rotate", {k: v for k, v in wrong_new.items()
                                    if k not in ("v", "typ", "sig")})
    assert refusal(orga.rotate, wrong_new) == "bad_signature"  # new key did not sign

    only_new = rotate_request(alice, Key(), who, now=clock())
    assert refusal(orga.rotate, only_new) == "no_credential"   # old half by another identity's key

    forged_old = rotate_request(old, Key(), who, now=clock())
    forged_old["sig"] = alice.sign("rotate", {k: v for k, v in forged_old.items()
                                              if k not in ("v", "typ", "sig")})["sig"]
    assert refusal(orga.rotate, forged_old) == "bad_signature"

    other = Key()
    inner = other.sign("rotate_new", {"identity": "alice@orga", "old_kid": old.kid,
                                      "kid": other.kid, "pub": other.pub, "jti": "x" * 22,
                                      "iat": clock()})
    disagree = old.sign("rotate", {"identity": who, "kid": old.kid, "jti": "x" * 22,
                                   "iat": clock(), "new": inner})
    assert refusal(orga.rotate, disagree) == "malformed"

    assert refusal(orga.rotate, rotate_request(old, old, who, now=clock())) == "key_reused"
    assert refusal(orga.rotate, rotate_request(old, alice, who, now=clock())) == "key_reused"
    assert refusal(orga.rotate, rotate_request(old, Key(), who, now=clock() - 61)) == "stale"

    good = rotate_request(old, Key(), who, now=clock())
    assert orga.rotate(copy.deepcopy(good))
    assert refusal(orga.rotate, good) == "credential_revoked"           # the same request again
    assert refusal(orga.rotate, rotate_request(old, Key(), who,
                                               now=clock())) == "credential_revoked"
    assert refusal(orga.renew, renew_request(old, who, now=clock())) == "credential_revoked"


def test_rotation_at_credential_expiry_is_refused() -> None:
    world, clock, cycles = setup()
    key = world.ids["assistant"].key
    clock.now = world.ids["assistant"].cred["exp"]
    assert refusal(cycles["orga"].rotate, rotate_request(key, Key(), "assistant@orga",
                                                         now=clock())) == "credential_expired"


async def test_what_the_old_key_signed_before_rotation_still_verifies_as_evidence() -> None:
    world, clock, cycles = setup()
    await world.alice.ask(ASK)
    sent = world.net.sent("gobetween", "service")[0]["request"]
    envelope, _ = core.take_envelope(core.NLIPMessage.model_validate(sent))
    note = envelope["notes"][-1]
    old, new, cred = await rotate(world, clock, cycles, "gobetween")
    record = cycles["orgb"].store.key(old.kid)
    assert record["reason"] == "rotated" and not record["good"]
    core.verify_sig(note, record["credential"]["pub"], old.kid)  # kept, and still checkable
    core.verify_sig(record["credential"], world.anchors["orgb"].pub, world.anchors["orgb"].kid)


async def test_a_session_continues_only_with_the_new_key() -> None:
    world, clock, cycles = setup()
    await world.alice.ask(ASK)
    session = world.alice.client.session("assistant")
    old, new, cred = await rotate(world, clock, cycles, "alice")
    clock.now += 11
    with pytest.raises(Exception):
        await session.send(core.NLIPMessage.text("Also add one stapler."))
    assert "credential_revoked" in codes(world)
    install(world, "alice", new, cred)
    reply = await session.send(core.NLIPMessage.text("Also add one stapler."))
    assert reply is not None and len(world.service.actions) == 2


# ---------------------------------------------------------------- 3.3 recovery

async def test_recovered_agent_works_and_the_lost_key_stays_refused() -> None:
    world, clock, cycles = setup()
    await world.alice.ask(ASK)
    orgb, lost = cycles["orgb"], world.ids["gobetween"].key
    code = orgb.recover("gobetween@orgb")
    assert orgb.store.good_kids("gobetween@orgb") == []
    clock.now += 11
    ok, _ = await try_ask(world, "Also add one stapler.")   # the lost key, still in use
    assert not ok and "credential_revoked" in codes(world)

    new = Key()
    cred = orgb.enrol(enrol_request(new, "gobetween@orgb", code, now=clock()))
    install(world, "gobetween", new, cred)
    ok, result = await try_ask(world, "Also add one stapler.")
    assert ok, result
    assert len(world.service.actions) == 2

    # Whoever holds the lost key gets nothing back.
    who = "gobetween@orgb"
    assert refusal(orgb.renew, renew_request(lost, who, now=clock())) == "credential_revoked"
    assert refusal(orgb.rotate, rotate_request(lost, Key(), who,
                                               now=clock())) == "credential_revoked"
    again = orgb.issue_code(who, "recover")
    assert refusal(orgb.enrol, enrol_request(lost, who, again, now=clock())) == "key_reused"
    assert orgb.store.key(lost.kid)["reason"] == "recovered"


def test_recovery_needs_the_administrator() -> None:
    world, clock, cycles = setup()
    orga, orgb = cycles["orga"], cycles["orgb"]
    key = world.ids["gobetween"].key
    assert refusal(orgb.handle, "recover", {"identity": "gobetween@orgb"}) == "malformed"
    assert refusal(orgb.handle, "issue_code", {"identity": "gobetween@orgb"}) == "malformed"
    assert refusal(orga.recover, "gobetween@orgb") == "not_permitted"   # another organisation
    assert refusal(orgb.recover, "nobody@orgb") == "no_credential"
    # A plain enrolment code is not a way round recovery while the name has a history.
    world.logins["orgb"].revoke(key.kid)
    code = orgb.issue_code("gobetween@orgb")
    assert refusal(orgb.enrol, enrol_request(Key(), "gobetween@orgb", code,
                                             now=clock())) == "recovery_required"
    # And a recovery code does not create a name that never existed.
    stray = orgb.issue_code("nobody@orgb", "recover")
    assert refusal(orgb.enrol, enrol_request(Key(), "nobody@orgb", stray,
                                             now=clock())) == "no_credential"


async def test_a_request_already_seen_stays_refused_after_the_receivers_recovery() -> None:
    world, clock, cycles = setup()
    await world.alice.ask(ASK)
    seen = world.net.sent("gobetween", "service")[0]["request"]
    code = cycles["orgb"].recover("service@orgb")
    new = Key()
    install(world, "service", new, cycles["orgb"].enrol(
        enrol_request(new, "service@orgb", code, now=clock())))
    clock.now += 11
    ok, result = await try_ask(world, "Also add one stapler.")
    assert ok, result  # the recovered service works
    reply = await world.net.deliver("gobetween", "service", copy.deepcopy(seen))
    assert reply.status_code == 403 and "replayed" in reply.text
    assert len(world.service.actions) == 2


async def test_a_cancelled_request_stays_cancelled_after_the_users_recovery() -> None:
    world, clock, cycles = setup()
    seen: dict = {}

    def hold(src: str, dst: str, body: dict) -> None:
        if (src, dst) == ("gobetween", "service") and not seen:
            envelope, _ = core.take_envelope(core.NLIPMessage.model_validate(body))
            seen["rid"] = envelope["origin"]["rid"]
            alice = world.ids["alice"]
            world.logins["orga"].handle("cancel", alice.key.sign("cancel", {
                "rid": seen["rid"], "iss": alice.id, "kid": alice.key.kid, "iat": clock()}))

    world.net.on_request = hold
    ok, _ = await try_ask(world)
    assert not ok and "request_cancelled" in codes(world)
    world.net.on_request = None

    code = cycles["orga"].recover("alice@orga")
    new = Key()
    install(world, "alice", new, cycles["orga"].enrol(
        enrol_request(new, "alice@orga", code, now=clock())))
    subject = rid_subject("alice@orga", seen["rid"])
    answer = world.logins["orga"].status({"subject": subject, "nonce": "n" * 16})
    assert answer["state"] == "cancelled"
    clock.now += 11
    ok, result = await try_ask(world, "Also add one stapler.")  # a new request is fine
    assert ok, result


# ---------------------------------------------------------------- older code, newer event

@pytest.mark.parametrize("later", ["revoke", "recover", "redeem_other"])
def test_an_unused_code_dies_with_any_later_event_for_the_name(later: str) -> None:
    """Found on 24 November 2026 by review: recover twice, use the second code,
    revoke, then present the first code. It issued a live key for a revoked name."""
    world, clock, cycles = setup()
    orgb, who = cycles["orgb"], "gobetween@orgb"
    stale = orgb.recover(who)
    if later == "revoke":
        newer = orgb.recover(who)
        orgb.enrol(enrol_request(Key(), who, newer, now=clock()))
        orgb.revoke(who)
    elif later == "recover":
        orgb.recover(who)
    else:
        newer = orgb.issue_code(who, "recover")
        orgb.enrol(enrol_request(Key(), who, newer, now=clock()))
        orgb.store.revoke_identity(who, "administrator", clock())
    live = len(orgb.store.good_kids(who))
    assert refusal(orgb.enrol, enrol_request(Key(), who, stale, now=clock())) == "code_used"
    assert len(orgb.store.good_kids(who)) == live == 0


def test_two_rotations_at_once_from_one_old_key_leave_one_live_key() -> None:
    for _ in range(20):
        world, clock, cycles = setup()
        orga, old, who = cycles["orga"], world.ids["assistant"].key, "assistant@orga"
        requests = [rotate_request(old, Key(), who, now=clock()) for _ in range(8)]
        results: list[str] = []
        start = threading.Barrier(len(requests))

        def turn(request: dict) -> None:
            start.wait()
            try:
                orga.rotate(request)
                results.append("issued")
            except Refused as error:
                results.append(error.code)

        threads = [threading.Thread(target=turn, args=(r,)) for r in requests]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert results.count("issued") == 1 and set(results) <= {"issued", "credential_revoked"}
        assert len(orga.store.good_kids(who)) == 1
