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
| unused code, then another code for the name is redeemed, or the name is revoked or recovered | - | code_used (also when every key was already revoked) | - | - | - | - | - |
| unused code, then the name renews or rotates | - | NOT ended (policy as approved): already_enrolled while a key is live; issues at credential expiry if the code is still within its own lifetime | - | - | code_expired once the code's own time is up | - | after a revocation: code_used |
| refused renewal, rotation or redemption | - | ends no code, records no lifecycle event, changes no key | - | - | - | - | - |

| reply LOST after the server issued (enrol, rotate) | - | the retry asks "was my key issued", gets the credential, keeps the same key; one key at the server | - | - | - | - | pending key revoked meanwhile: retired, a new key is made |
| request lost BEFORE the server saw it (enrol, rotate) | - | the retry sends again with the same pending key | - | - | - | - | - |
| expired, never revoked key + ordinary code | new key issued, old one retired as "expired" | - | - | - | one millisecond before expiry: already_enrolled | - | revoked (expired or not): recovery_required |

| installation INTERRUPTED after the server issued (enrol, rotate, recovery), at each step: keeping the old key, writing the credential, replacing the credential file, writing the key, replacing the key file, removing the pending files | - | the pending key is still on disk after the failure; the retry installs that same key and its credential; the server issued nothing more; pending files go only at the end | - | - | - | - | - |

Promises that are not refusals:
| a new credential puts the agent on nobody's list                   | not_permitted in the role, rules files unchanged |
| renewal does not bring back withdrawn trust                        | untrusted_org |
| a request already seen stays refused after the receiver's recovery | replayed |
| a cancelled request stays cancelled after the user's recovery      | cancelled |

Not tested here: a login server's own key (policy 6, not built); binding an
enrolment code to the agent's host (the code is a bearer secret for ten minutes).
"""

import copy
import json
import threading

import pytest

from nlip_trail import core
from nlip_trail.core import Key, Refused
from nlip_trail.lifecycle import (Lifecycle, MemoryStore, code_digest, enrol_request,
                                  renew_request, rotate_request)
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
def test_an_unused_code_ends_on_redemption_revocation_or_recovery(later: str) -> None:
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


# ---------------------------------------------------------------- test harness: ports

def test_port_range_never_passes_65535() -> None:
    """Found by Codex on 24 November 2026: a base near the top of the port space
    made base + offset exceed 65535 and the allocator raised OverflowError.
    | candidate base            | expected |
    | 65535, 65531, 65530       | skipped: base + 6 is not a port |
    | 65529 (65529 + 6 = 65535) | the highest base the bound allows |
    | only too-high candidates  | RuntimeError, never OverflowError |"""
    from nlip_trail.lifecycle_cast import HIGHEST_PORT, PORT_SPAN, _candidate, free_base_port

    low = _candidate()
    while low + PORT_SPAN - 1 > HIGHEST_PORT:
        low = _candidate()
    offered = iter([65535, 65531, 65530, low])
    seen: list[int] = []

    def candidate() -> int:
        seen.append(next(offered))
        return seen[-1]

    assert free_base_port(candidate) == low and seen == [65535, 65531, 65530, low]
    assert HIGHEST_PORT - (PORT_SPAN - 1) == 65529  # the highest base the bound allows
    with pytest.raises(RuntimeError, match="no free ports"):
        free_base_port(lambda: 65535, attempts=5)
    with pytest.raises(RuntimeError, match="no free ports"):
        free_base_port(lambda: 65530, attempts=5)


# ---------------------------------------------------------------- policy 2: expiry, then enrol again

def test_an_expired_agent_enrols_again_with_an_ordinary_code() -> None:
    """Found by Codex on 24 November 2026 (R2): this returned already_enrolled,
    which contradicted policy 2."""
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "assistant@orga"
    old = world.ids["assistant"].key
    exp = world.ids["assistant"].cred["exp"]
    clock.now = exp - 0.001
    code = orga.issue_code(who)
    assert refusal(orga.enrol, enrol_request(Key(), who, code, now=clock())) == "already_enrolled"
    clock.now = exp
    new = Key()
    cred = orga.enrol(enrol_request(new, who, code, now=clock()))
    assert cred["kid"] == new.kid
    assert orga.store.good_kids(who) == [new.kid]
    assert orga.store.key(old.kid)["reason"] == "expired" and not orga.store.key(old.kid)["good"]
    # The retired key gets nothing afterwards.
    assert refusal(orga.renew, renew_request(old, who, now=clock())) == "credential_revoked"


@pytest.mark.parametrize("when", ["before_expiry", "after_expiry"])
def test_a_revoked_name_cannot_use_expiry_to_avoid_recovery(when: str) -> None:
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "assistant@orga"
    exp = world.ids["assistant"].cred["exp"]
    if when == "before_expiry":
        orga.revoke(who)
        clock.now = exp + 1
    else:
        clock.now = exp + 1
        orga.revoke(who)
    code = orga.issue_code(who)
    assert refusal(orga.enrol, enrol_request(Key(), who, code, now=clock())) == "recovery_required"
    assert orga.store.good_kids(who) == []
    recovery = orga.recover(who)
    assert orga.enrol(enrol_request(Key(), who, recovery, now=clock()))


async def test_expired_cast_enrols_again_and_works() -> None:
    world, clock, cycles = setup()
    await world.alice.ask(ASK)
    clock.now += 86_401
    ok, _ = await try_ask(world, "Also add one stapler.")
    assert not ok and "credential_expired" in codes(world)
    for name in world.parties():
        org = world.ids[name].id.partition("@")[2]
        key = Key()
        code = cycles[org].issue_code(world.ids[name].id)
        install(world, name, key, cycles[org].enrol(
            enrol_request(key, world.ids[name].id, code, now=clock())))
    ok, result = await try_ask(world, "Also add one stapler.")
    assert ok, result
    assert len(world.service.actions) == 2


# ---------------------------------------------------------------- lost replies (the agent's side)

class Line:
    """The agent's connection to its login server. ``lose`` lists, per enrolment
    or rotation request, what goes wrong: "reply" (the server acts, the answer
    never arrives) or "request" (the server never sees it). ``lose_questions``
    is how many "was my key issued" questions get no answer first."""

    def __init__(self, cycle, lose: list, lose_questions: int = 0) -> None:
        self.cycle, self.lose, self.calls = cycle, list(lose), []
        self.lose_questions = lose_questions

    def __call__(self, address, tls, op, payload):
        if op == "credential":
            fault = "reply" if self.lose_questions > 0 else None
            self.lose_questions -= 1 if fault else 0
        else:
            fault = self.lose.pop(0) if self.lose else None
        self.calls.append((op, fault))
        if fault == "request":
            raise TimeoutError("request lost")
        answer = self.cycle.handle(op, copy.deepcopy(payload))
        if fault == "reply":
            raise TimeoutError("reply lost")
        return answer


def agent_dir(tmp_path, monkeypatch, cycle, lose, who="agent@orga"):
    from nlip_trail import lifecycle_deploy as client

    line = Line(cycle, lose)
    monkeypatch.setattr(client, "_login", lambda state, name: (who, "unused", None))
    monkeypatch.setattr(client, "_ask", line)
    return client, line, tmp_path


def kid_of(path) -> str:
    return Key.from_pem(path.read_bytes()).kid


# After a lost reply the server has acted, and the next attempt finds that out by
# asking, so no further request is sent: a lost reply can only come last.
@pytest.mark.parametrize("lose", [["reply"], ["request"], ["request", "request"],
                                  ["request", "reply"], ["request", "request", "reply"]])
def test_enrolment_survives_lost_requests_and_replies(tmp_path, monkeypatch, lose) -> None:
    """Found by Codex on 24 November 2026 (R1): a retry made a new key over the
    one the server had issued a credential for."""
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "agent@orga"
    orga.clock = __import__("time").time  # the agent's requests are stamped with real time
    world.logins["orga"].clock = orga.clock
    client, line, root = agent_dir(tmp_path, monkeypatch, orga, lose)
    code = orga.issue_code(who)
    first_pending = None
    for attempt in range(len(lose)):
        with pytest.raises(TimeoutError):
            client.enrol(root, "agent", code)
        pending = kid_of(root / "agent" / "pending-key.pem")
        first_pending = first_pending or pending
        assert pending == first_pending  # never replaced while the outcome is unknown
        assert not (root / "agent" / "key.pem").exists()
    cred = client.enrol(root, "agent", code)
    assert cred["kid"] == first_pending == kid_of(root / "agent" / "key.pem")
    assert orga.store.good_kids(who) == [first_pending]
    assert len([k for k, c in world.logins["orga"].creds.items() if c["sub"] == who]) == 1
    assert not (root / "agent" / "pending-key.pem").exists()
    assert not (root / "agent" / "pending-request.json").exists()
    assert json.loads((root / "agent" / "cred.json").read_text()) == cred


@pytest.mark.parametrize("lose", [["reply"], ["request"], ["request", "request"],
                                  ["request", "reply"]])
def test_rotation_survives_lost_requests_and_replies(tmp_path, monkeypatch, lose) -> None:
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "agent@orga"
    orga.clock = __import__("time").time
    world.logins["orga"].clock = orga.clock
    old = Key()
    old_cred = orga.enrol(enrol_request(old, who, orga.issue_code(who)))
    client, line, root = agent_dir(tmp_path, monkeypatch, orga, lose)
    (root / "agent").mkdir()
    (root / "agent" / "key.pem").write_bytes(old.to_pem())
    (root / "agent" / "cred.json").write_text(json.dumps(old_cred))
    first_pending = None
    for attempt in range(len(lose)):
        with pytest.raises(TimeoutError):
            client.rotate(root, "agent")
        pending = kid_of(root / "agent" / "pending-key.pem")
        first_pending = first_pending or pending
        assert pending == first_pending
        assert kid_of(root / "agent" / "key.pem") == old.kid  # still holds what it had
    cred = client.rotate(root, "agent")
    assert cred["kid"] == first_pending == kid_of(root / "agent" / "key.pem")
    assert orga.store.good_kids(who) == [first_pending]
    assert orga.store.key(old.kid)["reason"] == "rotated"
    keys = [k for k, c in world.logins["orga"].creds.items() if c["sub"] == who]
    assert sorted(keys) == sorted([old.kid, first_pending])  # one rotation, not two
    retired = list((root / "agent" / "retired").iterdir())
    assert len(retired) == 1 and kid_of(retired[0] / "key.pem") == old.kid
    assert not (root / "agent" / "pending-key.pem").exists()


def test_a_lost_answer_to_the_question_changes_nothing(tmp_path, monkeypatch) -> None:
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "agent@orga"
    orga.clock = __import__("time").time
    world.logins["orga"].clock = orga.clock
    client, line, root = agent_dir(tmp_path, monkeypatch, orga, ["reply"])
    line.lose_questions = 2
    code = orga.issue_code(who)
    with pytest.raises(TimeoutError):
        client.enrol(root, "agent", code)
    issued = kid_of(root / "agent" / "pending-key.pem")
    for _ in range(2):
        with pytest.raises(TimeoutError):
            client.enrol(root, "agent", code)
        assert kid_of(root / "agent" / "pending-key.pem") == issued
    assert client.enrol(root, "agent", code)["kid"] == issued
    assert orga.store.good_kids(who) == [issued]


def test_a_pending_key_revoked_meanwhile_is_retired_and_replaced(tmp_path, monkeypatch) -> None:
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "agent@orga"
    orga.clock = __import__("time").time
    world.logins["orga"].clock = orga.clock
    client, line, root = agent_dir(tmp_path, monkeypatch, orga, ["reply"])
    with pytest.raises(TimeoutError):
        client.enrol(root, "agent", orga.issue_code(who))
    issued = kid_of(root / "agent" / "pending-key.pem")
    recovery = orga.recover(who)  # the administrator revokes it before the agent retries
    cred = client.enrol(root, "agent", recovery)
    assert cred["kid"] != issued and orga.store.good_kids(who) == [cred["kid"]]
    kept = list((root / "agent" / "retired").iterdir())
    assert [kid_of(d / "key.pem") for d in kept] == [issued]  # kept, not deleted


def test_the_question_was_my_key_issued_gives_nothing_to_others() -> None:
    world, clock, cycles = setup()
    orga = cycles["orga"]
    key, other = world.ids["assistant"].key, world.ids["alice"].key
    from nlip_trail.lifecycle import credential_request
    ask = lambda k, who, at=None: credential_request(k, who, now=clock() if at is None else at)  # noqa: E731
    assert orga.credential(ask(key, "assistant@orga")) == world.ids["assistant"].cred
    assert refusal(orga.credential, ask(Key(), "assistant@orga")) == "no_credential"
    assert refusal(orga.credential, ask(other, "assistant@orga")) == "no_credential"
    forged = ask(key, "assistant@orga")
    forged["sig"] = other.sign("credential", {k: v for k, v in forged.items()
                                              if k not in ("v", "typ", "sig")})["sig"]
    assert refusal(orga.credential, forged) == "bad_signature"
    assert refusal(orga.credential, ask(key, "assistant@orga", clock() - 61)) == "stale"
    assert refusal(cycles["orgb"].credential, ask(key, "assistant@orga")) == "not_permitted"
    before = copy.deepcopy(world.logins["orga"].creds)
    orga.credential(ask(key, "assistant@orga"))
    assert world.logins["orga"].creds == before  # asking changes nothing
    world.logins["orga"].revoke(key.kid)
    assert refusal(orga.credential, ask(key, "assistant@orga")) == "credential_revoked"


# ---------------------------------------------------------------- interrupted installation

FAULTS = ["retire", "write credential", "replace credential", "write key", "replace key",
          "clear pending"]


def break_at(monkeypatch, client, fault: str) -> list[bool]:
    """Make one step of installing an issued key fail once, as a crash or a full
    disk would. Returns a flag that says whether the failure happened."""
    import os as real_os

    fired = [False]

    def once() -> None:
        if not fired[0]:
            fired[0] = True
            raise OSError(f"interrupted at: {fault}")

    if fault == "retire":
        original = client._retire  # noqa: SLF001
        monkeypatch.setattr(client, "_retire", lambda *a: (once(), original(*a))[1])
    elif fault == "clear pending":
        original = client._clear_pending  # noqa: SLF001
        monkeypatch.setattr(client, "_clear_pending", lambda *a: (once(), original(*a))[1])
    elif fault.startswith("write"):
        original = client._write_atomic  # noqa: SLF001
        wanted = "cred.json" if "credential" in fault else "key.pem"

        def write(path, data, private=False):
            if path.name == wanted:
                once()
            return original(path, data, private)

        monkeypatch.setattr(client, "_write_atomic", write)
    else:
        wanted = "cred.json" if "credential" in fault else "key.pem"
        original = real_os.replace

        def replace(src, dst):
            if str(dst).endswith(wanted) and "retired" not in str(dst):
                once()
            return original(src, dst)

        monkeypatch.setattr(client.os, "replace", replace)
    return fired


# A first enrolment has no earlier key to keep, so that one combination does not exist.
@pytest.mark.parametrize("operation,fault", [(o, f) for o in ("enrol", "rotate", "recover")
                                             for f in FAULTS if (o, f) != ("enrol", "retire")])
def test_interrupted_installation_is_finished_by_the_retry(tmp_path, monkeypatch,
                                                           operation: str, fault: str) -> None:
    """Found by Codex on 24 November 2026 (R4): a failed credential write after
    the server had issued left no pending key and no credential; the retry got
    code_used (enrolment) or rotated a second time."""
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "agent@orga"
    orga.clock = __import__("time").time
    world.logins["orga"].clock = orga.clock
    client, line, root = agent_dir(tmp_path, monkeypatch, orga, [])
    agent = root / "agent"
    had = None
    if operation != "enrol":  # the agent already runs with a key
        had = Key()
        first = orga.enrol(enrol_request(had, who, orga.issue_code(who)))
        agent.mkdir()
        (agent / "key.pem").write_bytes(had.to_pem())
        (agent / "cred.json").write_text(json.dumps(first))
    if operation == "enrol":
        code = orga.issue_code(who)
        call = lambda: client.enrol(root, "agent", code)  # noqa: E731
    elif operation == "recover":
        code = orga.recover(who)
        call = lambda: client.enrol(root, "agent", code)  # noqa: E731
    else:
        call = lambda: client.rotate(root, "agent")  # noqa: E731
    before = set(world.logins["orga"].creds)

    fired = break_at(monkeypatch, client, fault)
    with pytest.raises(OSError, match="interrupted at"):
        call()
    assert fired[0]
    issued = set(world.logins["orga"].creds) - before
    assert len(issued) == 1  # the server did issue
    kid = next(iter(issued))
    # The only copy of the issued key that is guaranteed to exist is still there.
    assert kid_of(agent / "pending-key.pem") == kid

    cred = call()  # the retry
    assert cred["kid"] == kid
    assert set(world.logins["orga"].creds) - before == {kid}  # nothing more was issued
    assert orga.store.good_kids(who) == [kid]
    assert kid_of(agent / "key.pem") == kid
    assert json.loads((agent / "cred.json").read_text()) == cred
    assert not (agent / "pending-key.pem").exists()
    assert not (agent / "pending-request.json").exists()
    assert not list(agent.glob("*.tmp"))
    if had is not None:  # the earlier key is kept exactly once, with its own credential
        kept = [d for d in (agent / "retired").iterdir()]
        assert [kid_of(d / "key.pem") for d in kept] == [had.kid]
        assert json.loads((kept[0] / "cred.json").read_text())["kid"] == had.kid
        assert orga.store.key(had.kid)["reason"] == ("rotated" if operation == "rotate"
                                                     else "recovered")


@pytest.mark.parametrize("operation", ["enrol", "rotate"])
def test_installation_interrupted_twice_then_finished(tmp_path, monkeypatch,
                                                      operation: str) -> None:
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "agent@orga"
    orga.clock = __import__("time").time
    world.logins["orga"].clock = orga.clock
    client, line, root = agent_dir(tmp_path, monkeypatch, orga, [])
    agent = root / "agent"
    if operation == "rotate":
        had = Key()
        agent.mkdir()
        (agent / "key.pem").write_bytes(had.to_pem())
        (agent / "cred.json").write_text(json.dumps(
            orga.enrol(enrol_request(had, who, orga.issue_code(who)))))
        call = lambda: client.rotate(root, "agent")  # noqa: E731
    else:
        code = orga.issue_code(who)
        call = lambda: client.enrol(root, "agent", code)  # noqa: E731
    before = set(world.logins["orga"].creds)
    for fault in ("write key", "clear pending"):
        with monkeypatch.context() as patch:
            break_at(patch, client, fault)
            with pytest.raises(OSError):
                call()
        assert (agent / "pending-key.pem").exists()
    cred = call()
    assert set(world.logins["orga"].creds) - before == {cred["kid"]}
    assert kid_of(agent / "key.pem") == cred["kid"] and not (agent / "pending-key.pem").exists()


# ---------------- which events end an unused code (policy 1, as approved 24 November 2026)

def state_of(cycle, who: str):
    login = cycle.store.login
    return (sorted((k, k in login.revoked, c["exp"]) for k, c in login.creds.items()
                   if c["sub"] == who), copy.deepcopy(cycle.store.codes), list(cycle.events))


@pytest.mark.parametrize("redeem", ["first", "second"])
def test_issuing_a_second_code_leaves_the_first_valid_until_one_is_redeemed(redeem) -> None:
    world, clock, cycles = setup()
    forget(world, "assistant")
    orga, who = cycles["orga"], "assistant@orga"
    codes_ = [orga.issue_code(who), orga.issue_code(who)]
    assert [orga.store.code(code_digest(c))["used"] for c in codes_] == [False, False]
    use, other = (codes_ if redeem == "first" else codes_[::-1])
    assert orga.enrol(enrol_request(Key(), who, use, now=clock()))
    assert refusal(orga.enrol, enrol_request(Key(), who, other, now=clock())) == "code_used"


def test_revocation_ends_codes_even_when_every_key_is_already_revoked() -> None:
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "assistant@orga"
    assert orga.revoke(who) == 1
    ordinary, recovery = orga.issue_code(who), orga.issue_code(who, "recover")
    assert orga.revoke(who) == 0  # nothing left to revoke; the codes still end
    assert refusal(orga.enrol, enrol_request(Key(), who, ordinary, now=clock())) == "code_used"
    assert refusal(orga.enrol, enrol_request(Key(), who, recovery, now=clock())) == "code_used"
    assert orga.store.good_kids(who) == []


def test_recovery_ends_older_codes_and_its_own_new_code_works() -> None:
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "assistant@orga"
    older = [orga.issue_code(who), orga.issue_code(who, "recover")]
    fresh = orga.recover(who)
    for code in older:
        assert refusal(orga.enrol, enrol_request(Key(), who, code, now=clock())) == "code_used"
    assert orga.enrol(enrol_request(Key(), who, fresh, now=clock()))


def test_refused_requests_end_no_code_and_are_not_recorded_as_events() -> None:
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "assistant@orga"
    key, other = world.ids["assistant"].key, world.ids["alice"].key
    code = orga.issue_code(who)
    before = state_of(orga, who)
    forged = renew_request(key, who, now=clock())
    forged["sig"] = other.sign("renew", {k: v for k, v in forged.items()
                                         if k not in ("v", "typ", "sig")})["sig"]
    assert refusal(orga.renew, forged) == "bad_signature"
    assert refusal(orga.renew, renew_request(key, who, now=clock() - 61)) == "stale"
    assert refusal(orga.rotate, rotate_request(key, key, who, now=clock())) == "key_reused"
    assert refusal(orga.rotate, rotate_request(other, Key(), who, now=clock())) == "no_credential"
    assert refusal(orga.enrol, enrol_request(Key(), who, code, now=clock())) == "already_enrolled"
    assert refusal(orga.enrol, enrol_request(Key(), "alice@orga", code,
                                             now=clock())) == "code_wrong_identity"
    assert state_of(orga, who) == before  # no key, no code, no recorded event changed
    assert not orga.store.code(code_digest(code))["used"]


@pytest.mark.parametrize("event", ["renew", "rotate"])
def test_renewal_and_rotation_leave_an_unused_code_as_it_is(event: str) -> None:
    """Policy as approved: renewal and rotation are not among the events that end
    a code. Codex observed this on 24 November 2026 (code-event-probe.json); it is
    the intended behaviour, and its limit is stated here.

    With the default lifetimes the surviving code is useless: the credential the
    renewal or rotation issued lasts a day and the code ten minutes, so the code
    is refused as already_enrolled until it expires."""
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "assistant@orga"
    key = world.ids["assistant"].key
    code = orga.issue_code(who)
    if event == "renew":
        orga.renew(renew_request(key, who, now=clock()))
    else:
        orga.rotate(rotate_request(key, Key(), who, now=clock()))
    assert [e["event"] for e in orga.events][-1] == ("renewed" if event == "renew" else "rotated")
    assert not orga.store.code(code_digest(code))["used"]
    live = orga.store.good_kids(who)
    assert len(live) == 1
    # It cannot add a second live key, now or at the last moment of its own life.
    assert refusal(orga.enrol, enrol_request(Key(), who, code, now=clock())) == "already_enrolled"
    clock.now += 599.9
    assert refusal(orga.enrol, enrol_request(Key(), who, code, now=clock())) == "already_enrolled"
    assert orga.store.good_kids(who) == live and not orga.store.code(code_digest(code))["used"]
    clock.now += 0.2
    assert refusal(orga.enrol, enrol_request(Key(), who, code, now=clock())) == "code_expired"


@pytest.mark.parametrize("event", ["renew", "rotate"])
def test_a_surviving_code_issues_only_if_the_credential_expires_first(event: str) -> None:
    """The practical limit of the policy above: when credentials are configured to
    expire before codes do, a code that survived a renewal or rotation issues a
    new key at credential expiry, exactly as an ordinary re-enrolment after expiry
    does (policy 2). It never gives a second live key."""
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "assistant@orga"
    orga.cred_lifetime = 10.0  # shorter than the ten-minute code
    key = world.ids["assistant"].key
    code = orga.issue_code(who)
    if event == "renew":
        cred = orga.renew(renew_request(key, who, now=clock()))
    else:
        cred = orga.rotate(rotate_request(key, Key(), who, now=clock()))
    clock.now = cred["exp"] - 0.001
    assert refusal(orga.enrol, enrol_request(Key(), who, code, now=clock())) == "already_enrolled"
    clock.now = cred["exp"]
    new = Key()
    assert orga.enrol(enrol_request(new, who, code, now=clock()))["kid"] == new.kid
    assert orga.store.good_kids(who) == [new.kid]  # one live key, the expired one retired


@pytest.mark.parametrize("event", ["renew", "rotate"])
def test_a_surviving_code_cannot_stand_in_for_recovery(event: str) -> None:
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "assistant@orga"
    key = world.ids["assistant"].key
    code = orga.issue_code(who)
    if event == "renew":
        orga.renew(renew_request(key, who, now=clock()))
    else:
        orga.rotate(rotate_request(key, Key(), who, now=clock()))
    orga.revoke(who)
    assert refusal(orga.enrol, enrol_request(Key(), who, code, now=clock())) == "code_used"
    later = orga.issue_code(who)  # an ordinary code issued after the revocation
    assert refusal(orga.enrol, enrol_request(Key(), who, later, now=clock())) == "recovery_required"
    assert orga.store.good_kids(who) == []


# ---------------- a key file alone is not an installed pair

@pytest.mark.parametrize("credential_file", ["missing", "cut short", "for another key"])
def test_a_key_without_its_credential_is_reconciled_before_anything_is_issued(
        tmp_path, monkeypatch, credential_file: str) -> None:
    """The state Codex's probe produced with the earlier code: the issued key is
    in key.pem, there is no pending file, and the credential was never saved."""
    world, clock, cycles = setup()
    orga, who = cycles["orga"], "agent@orga"
    orga.clock = __import__("time").time
    world.logins["orga"].clock = orga.clock
    client, line, root = agent_dir(tmp_path, monkeypatch, orga, [])
    agent = root / "agent"
    agent.mkdir()
    key = Key()
    code = orga.issue_code(who)
    issued = orga.enrol(enrol_request(key, who, code))
    (agent / "key.pem").write_bytes(key.to_pem())
    if credential_file == "cut short":
        (agent / "cred.json").write_text(json.dumps(issued)[:40])
    elif credential_file == "for another key":
        (agent / "cred.json").write_text(json.dumps(world.ids["alice"].cred))
    before = set(world.logins["orga"].creds)
    cred = client.enrol(root, "agent", code)  # the retry, with the same used code
    assert cred == issued and set(world.logins["orga"].creds) == before
    assert json.loads((agent / "cred.json").read_text()) == issued
    assert kid_of(agent / "key.pem") == key.kid
    assert [op for op, _ in line.calls] == ["credential"]  # asked; nothing else was sent
    # And a rotation asked for in that state finishes the installation; it does not rotate.
    (agent / "cred.json").unlink()
    assert client.rotate(root, "agent") == issued
    assert set(world.logins["orga"].creds) == before


# ---------------- a code must survive being typed after a command

def test_a_code_never_begins_with_a_hyphen(monkeypatch) -> None:
    """Found on 24 November 2026: about one code in 64 began with "-", and the
    agent's enrol command took it for an option and stopped ("the following
    arguments are required: code"). It showed up as a test that failed once in
    thirteen runs."""
    from nlip_trail import lifecycle

    real = lifecycle.secrets.token_urlsafe
    queue = ["-starts-with-a-hyphen", "--two", "fine-inside-is-allowed"]
    monkeypatch.setattr(lifecycle.secrets, "token_urlsafe",
                        lambda n=32: queue.pop(0) if queue else real(n))
    assert lifecycle.new_code() == "fine-inside-is-allowed"
    monkeypatch.undo()
    world, clock, cycles = setup()
    codes_ = [cycles["orga"].issue_code("assistant@orga") for _ in range(3000)]
    assert not any(code.startswith("-") for code in codes_)
    assert len(set(codes_)) == 3000 and all(len(code) >= 43 for code in codes_)


def test_the_enrol_command_accepts_every_issued_code(tmp_path) -> None:
    """The command line itself: a code as issued must be accepted as an argument."""
    from nlip_trail import lifecycle, lifecycle_deploy

    parser_error = []
    for _ in range(300):
        code = lifecycle.new_code()
        try:
            lifecycle_deploy.main(["enrol", str(tmp_path / "nowhere"), "agent", code])
        except SystemExit as stop:      # argparse refusing the arguments
            parser_error.append((code, stop.code))
        except Exception:               # no such deployment: the arguments were accepted
            pass
    assert parser_error == []
