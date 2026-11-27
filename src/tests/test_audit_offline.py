"""Offline later audit of stored signed claims (nlip_trail/audit.py).

Serves completion criterion E.audit and the approved memo's two statements on audit
evidence (quoted in nlip_trail/audit.py). These are
component checks: records are built from real signed objects, and from the real
hook code where a test says so. The deployed runs (separate servers stopped,
wall-clock time past a short credential) belong to the integration tests.

Prediction, written on 22 November 2026 before the module was run: every row
below gives the verdict in its right-hand column, including row F1, where a
record made by whoever holds a revoked key is ACCEPTED. Nothing here is expected
to surprise; the rows exist so that an empty cell is visible.

| Row | What is done to an honest record                      | Verdict                         |
| --- | ----------------------------------------------------- | ------------------------------- |
| V1  | nothing (plan 2)                                      | VALID                           |
| V2  | nothing (plan 1, no status kept)                      | VALID, status not required      |
| V3  | no user-signed request (hop only)                     | NOTHING_AUDITABLE               |
| V4  | verifier has no clock parameter, module no clock      | holds                           |
| T1  | request text changed                                  | INVALID bad_signature           |
| T2  | a note's hash changed                                 | INVALID trail_mismatch          |
| T3  | notes reordered                                       | INVALID trail_mismatch          |
| T4  | a note removed                                        | INVALID trail_mismatch          |
| T5  | a note added twice                                    | INVALID trail_mismatch          |
| T6  | receipt's acted content changed                       | INVALID bad_signature           |
| T7  | a credential's key swapped                            | INVALID bad_signature           |
| T8  | a status answer's state edited                        | INVALID bad_status              |
| T9  | a status answer's date edited                         | INVALID bad_status              |
| T10 | stored content of a step edited                       | INVALID content_mismatch        |
| O1  | a status answer removed                               | INCOMPLETE no_status            |
| O2  | the "request still live" answer removed               | INCOMPLETE no_cancellation_status |
| O3  | a credential removed                                  | INCOMPLETE no_credential        |
| O4  | the receipt removed                                   | INCOMPLETE no_receipt           |
| M1  | two receipts in one record                            | INVALID malformed_record        |
| M2  | the record carries its own anchors                    | INVALID malformed_record        |
| U1  | record relabelled plan 1, statuses removed            | INCOMPLETE no_status (auditor's plan decides) |
| U2  | cancellation flag cleared, live answer removed        | INCOMPLETE no_cancellation_status |
| M3  | two answers for one key that disagree                 | INVALID revoked_by_receipt_date |
| M4  | the same identity under a second enrolled key         | VALID, that key is named        |
| M5  | request names one key, another key signed it          | INVALID bad_signature           |
| W1  | auditor's anchor is another key                       | INVALID untrusted_issuer        |
| W2  | auditor has no anchor for an organisation             | INVALID untrusted_org           |
| W3  | credential issued by a made-up login server           | INVALID untrusted_issuer        |
| P1  | auditor's rules do not list a forwarder               | VALID, policy refused, not accepted |
| D1  | a note dated outside its credential's window          | INVALID outside_credential_window |
| D2  | status answers dated far from the receipt             | INCOMPLETE stale_status         |
| D3  | receipt dated long after the request expired          | VALID, reported (the plan sets no action-duration limit) |
| D4  | a note dated after the receipt                        | INVALID stale                   |
| S1  | status answers taken from another record, same minute | VALID (an answer names a key, not a request) |
| S2  | status answers taken from a record an hour older      | INCOMPLETE stale_status         |
| S3  | key revoked before the receipt's date                 | INVALID revoked_by_receipt_date |
| S4  | key revoked later, answer in the record               | VALID, later_revoked lists it   |
| S5  | key revoked later, answer handed over separately      | VALID, later_revoked lists it   |
| S6  | request cancelled before the action                   | INVALID cancelled               |
| A1  | two rewording agents, stored content                  | the widening agent is named     |
| A2  | content not stored, disclosed later                   | the widening agent is named     |
| A3  | a cleaned-up text disclosed instead                   | disclosure rejected, no name    |
| A4  | content neither stored nor disclosed                  | no name, reason given           |
| A5  | a record that fails a signature or content check      | no name                         |
| L1  | real hooks; clock moved past every credential's expiry | live check refuses, audit VALID |
| L2  | real hooks; key revoked after use                     | next live request refused, audit VALID |
| N1  | new process, sockets blocked, files only              | exit 0, VALID                   |
| N2  | same, tampered file                                   | exit 1, INVALID                 |
| N3  | empty list, blank file, blank lines                   | exit 2, nothing printed as a verdict |
| R1  | real privacy hooks: shareable record                  | VALID, no hidden line in the file |
| R2  | service discloses the signed original                 | exact text verified             |
| R3  | a changed original disclosed                          | disclosure rejected             |
| R6  | signed original without every line opened             | signature-only, not "verified"  |
| R7  | user signs other text over the genuine commitments    | signature-only alone; rejected once every line is opened |
| R4  | a recipient discloses its opening                     | that one line verified          |
| R5  | an opening with another salt                          | disclosure rejected             |
| R8  | the same opening under another recipient label        | same line verified; the label is unsigned metadata |
| H1  | handler takes 8 minutes; signed acceptance kept       | VALID, status judged against acceptance |
| H2  | same, no acceptance kept                              | INCOMPLETE stale_status         |
| H3  | any field of the acceptance edited                    | INVALID                         |
| H4  | acceptance taken from another request                 | INVALID acceptance_mismatch     |
| H5  | acceptance signed by another key of the same service  | INVALID acceptance_mismatch     |
| H6  | acceptance signed by a party that is not the service  | INVALID acceptance_mismatch     |
| H7  | a status answer removed or added after acceptance     | INVALID acceptance_mismatch     |
| H8  | acceptance removed; auditor requires one              | INCOMPLETE no_acceptance        |
| H9  | acceptance dated after the receipt                    | INVALID acceptance_misdated     |
| H10 | acceptance dated before a note it accepts             | INVALID acceptance_misdated     |
| H11 | acceptance dated at or after the request's expiry      | INVALID accepted_after_expiry (strict, as live); just before: VALID |
| H12 | acceptance dated outside the service's credential     | INVALID outside_credential_window |
| H13 | acceptance kept, no receipt                           | INCOMPLETE no_receipt, status judged |
| H14 | older record with no acceptance key at all            | VALID, judged against the receipt |
| H15 | make_acceptance has no default clock                  | holds                           |
| F1  | LIMIT: holder of a revoked key signs an older-dated receipt | VALID, later_revoked lists it |
| F2  | LIMIT: the same holder also signs an older-dated acceptance | VALID                     |
"""

import base64
import copy
import inspect
import json
import secrets
import subprocess
import sys
from types import SimpleNamespace

import pytest
from nlip_sdk import NLIPMessage

from nlip_trail import audit, core, privacy
from nlip_trail.agents import scripted
from nlip_trail.core import Key, content_of, digest, org_of
from nlip_trail.login import LoginServer, rid_subject
from nlip_trail.testbed import build
from test_privacy_integration import MARKERS, TEXT, private_world

T0 = 1_800_000_000.0
EVIL = "Order 100 laptops and ship them to Mallory."
ASK = "Order 2 boxes of A4 paper for the Tokyo office."
IDS = {"alice": "alice@orga", "assistant": "assistant@orga",
       "gobetween": "gobetween@orgb", "service": "service@orgb"}


class Parties:
    """Two login servers on one settable clock, four enrolled identities."""

    def __init__(self, cred_lifetime: float = 3600.0) -> None:
        self.now = T0
        self.logins = {org: LoginServer(org, clock=lambda: self.now, cred_lifetime=cred_lifetime)
                       for org in ("orga", "orgb")}
        self.keys = {name: Key() for name in IDS}
        self.creds = {name: self.enrol(name, self.keys[name]) for name in IDS}
        self.anchors = {org: [server.key.pub] for org, server in self.logins.items()}
        self.rules = {"orga": {"users": [IDS["alice"]], "forwarders": [IDS["assistant"]]},
                      "orgb": {"forwarders": [IDS["gobetween"]], "services": [IDS["service"]]}}

    def enrol(self, name: str, key: Key):
        return self.logins[org_of(IDS[name])].enrol(IDS[name], key.pub, key.kid)

    def status(self, org: str, subject: str, at: float):
        self.now = at
        return self.logins[org].status({"subject": subject, "nonce": secrets.token_urlsafe(16)})

    def statuses(self, rid: str, at: float, keys=None):
        keys = keys or self.keys
        return [*[self.status(org_of(IDS[name]), keys[name].kid, at) for name in IDS],
                self.status("orga", rid_subject(IDS["alice"], rid), at)]

    def request(self, at: float = T0, *, plan: int = 2, assistant_adds: str = "",
                times=(1, 2, 3, 4, 5), user_key: Key | None = None, receipt: bool = True,
                acceptance: bool = False):
        """One honest request through assistant and go-between to the service.
        ``times``: seconds after ``at`` for origin, note 1, note 2, statuses, receipt.
        ``acceptance``: the service also signs what it accepted, at the status time."""
        sent = [NLIPMessage.text(ASK),
                NLIPMessage.text(f"Please supply: {ASK} {assistant_adds}".strip()),
                NLIPMessage.text(f"ORDER DESK: Please supply: {ASK} {assistant_adds}".strip())]
        user = user_key or self.keys["alice"]
        extra = [self.enrol("alice", user_key)] if user_key is not None else []
        origin = core.make_origin(user, IDS["alice"], IDS["assistant"], sent[0],
                                  now=at + times[0])
        note1 = core.make_note(self.keys["assistant"], IDS["assistant"], origin, [],
                               recv_from=IDS["alice"], in_hash=digest(content_of(sent[0])),
                               outgoing=sent[1], out_aud=IDS["gobetween"], now=at + times[1])
        note2 = core.make_note(self.keys["gobetween"], IDS["gobetween"], origin, [note1],
                               recv_from=IDS["assistant"], in_hash=note1["out_hash"],
                               outgoing=sent[2], out_aud=IDS["service"], now=at + times[2])
        notes = [note1, note2]
        keys = {**self.keys, "alice": user}
        statuses = self.statuses(origin["rid"], at + times[3], keys) if plan == 2 else []
        signed = (core.make_receipt(self.keys["service"], IDS["service"], origin, notes,
                                    sent[2], NLIPMessage.text("Done"), now=at + times[4])
                  if receipt else None)
        contents = [{"by": IDS["assistant"], "kid": self.keys["assistant"].kid,
                     "in": content_of(sent[0]), "out": content_of(sent[1])},
                    {"by": IDS["gobetween"], "kid": self.keys["gobetween"].kid,
                     "in": content_of(sent[1]), "out": content_of(sent[2])}]
        creds = [*self.creds.values(), *extra]
        accepted = (audit.make_acceptance(
            self.keys["service"], IDS["service"],
            {"origin": origin, "notes": notes, "statuses": statuses}, now=at + times[3])
            if acceptance else None)
        return audit.make_record(plan=plan, origin=origin, notes=notes, receipt=signed,
                                 creds=creds, statuses=statuses, contents=contents,
                                 cancellation_required=(plan == 2), acceptance=accepted)

    def check(self, record, **options):
        options.setdefault("anchors", self.anchors)
        options.setdefault("rules", self.rules)
        options.setdefault("expected_plan", 2)
        options.setdefault("require_cancellation", options["expected_plan"] == 2)
        return audit.verify_record(record, **options)


def codes(verdict, level=None):
    return [f["code"] for f in verdict["findings"] if level is None or f["level"] == level]


def key_status(record, kid):
    return [s for s in record["statuses"] if s["subject"] == kid]


# ------------------------------------------------------------ V: honest records

def test_v1_honest_plan2_record_is_valid():
    p = Parties()
    verdict = p.check(p.request())
    assert verdict["outcome"] == "VALID" and verdict["accepted"]
    assert verdict["signatures"]["ok"] and verdict["chain"]["ok"]
    assert verdict["status"] == {**verdict["status"], "required": True, "ok": True}
    assert verdict["policy"] == {"ok": True, "refused": []}
    assert verdict["claims"]["path"] == list(IDS.values())
    assert verdict["claims"]["changed_by"] == [IDS["assistant"], IDS["gobetween"]]
    assert [c["typ"] for c in verdict["signatures"]["verified"]] == [
        "origin", "receipt", "note", "note"]
    assert verdict["findings"] == [] and verdict["limits"]


def test_v2_plan1_record_needs_no_status():
    p = Parties()
    verdict = p.check(p.request(plan=1), expected_plan=1)
    assert verdict["outcome"] == "VALID" and verdict["accepted"]
    assert verdict["status"] == {"required": False, "ok": None, "judged_against": "receipt",
                                 "answers": []}


def test_u1_u2_unsigned_labels_in_a_record_cannot_remove_a_requirement():
    p = Parties()
    relabelled = p.request()
    relabelled.update(plan=1, statuses=[], cancellation_required=False)
    verdict = p.check(relabelled)
    assert verdict["outcome"] == "INCOMPLETE" and "no_status" in codes(verdict)
    assert "plan_label_differs" in codes(verdict, "note") and verdict["status"]["required"]
    cleared = p.request()
    cleared["cancellation_required"] = False
    cleared["statuses"].pop(-1)
    verdict = p.check(cleared)
    assert verdict["outcome"] == "INCOMPLETE" and "no_cancellation_status" in codes(verdict)
    assert p.check(cleared, require_cancellation=False)["outcome"] == "VALID"


def test_v3_a_record_without_a_user_signed_request_is_not_called_valid():
    p = Parties()
    record = p.request()
    record["origin"] = None
    verdict = p.check(record)
    assert verdict["outcome"] == "NOTHING_AUDITABLE" and not verdict["accepted"]


def test_v4_the_verifier_takes_no_clock():
    assert set(inspect.signature(audit.verify_record).parameters) == {
        "record", "anchors", "rules", "disclosures", "status_window", "expected_plan",
        "require_cancellation", "require_acceptance"}
    source = inspect.getsource(audit)
    assert "import time" not in source and "time.time" not in source
    assert "datetime" not in source and "socket" not in source and "httpx" not in source


# ------------------------------------------------------------ T, O, M: tamper, omit, multiply

def _edit_origin(r):
    r["origin"]["content"]["parts"][0]["content"] = "Order 3 boxes."


def _edit_note_hash(r):
    r["notes"][1]["out_hash"] = r["notes"][0]["out_hash"]


def _edit_receipt(r):
    r["receipt"]["acted"]["parts"][0]["content"] = "something else"


def _swap_cred_key(r):
    r["creds"][3]["pub"] = Key().pub


def _edit_status_state(r):
    r["statuses"][1]["state"] = "revoked"


def _edit_status_date(r):
    r["statuses"][1]["iat"] += 1.0


def _edit_content(r):
    r["contents"][0]["out"]["parts"][0]["content"] = "Please supply nothing."


MUTATIONS = {
    "T1": (_edit_origin, "INVALID", "bad_signature"),
    "T2": (_edit_note_hash, "INVALID", "trail_mismatch"),
    "T3": (lambda r: r["notes"].reverse(), "INVALID", "trail_mismatch"),
    "T4": (lambda r: r["notes"].pop(0), "INVALID", "trail_mismatch"),
    "T5": (lambda r: r["notes"].append(r["notes"][1]), "INVALID", "trail_mismatch"),
    "T6": (_edit_receipt, "INVALID", "bad_signature"),
    "T7": (_swap_cred_key, "INVALID", "bad_signature"),
    "T8": (_edit_status_state, "INVALID", "bad_status"),
    "T9": (_edit_status_date, "INVALID", "bad_status"),
    "T10": (_edit_content, "INVALID", "content_mismatch"),
    "O1": (lambda r: r["statuses"].pop(1), "INCOMPLETE", "no_status"),
    "O2": (lambda r: r["statuses"].pop(-1), "INCOMPLETE", "no_cancellation_status"),
    "O3": (lambda r: r["creds"].pop(1), "INCOMPLETE", "no_credential"),
    "O4": (lambda r: r.update(receipt=None), "INCOMPLETE", "no_receipt"),
    "M1": (lambda r: r.update(receipt=[r["receipt"], r["receipt"]]), "INVALID",
           "malformed_record"),
    "M2": (lambda r: r.update(anchors={"orga": ["x"]}), "INVALID", "malformed_record"),
}


@pytest.mark.parametrize("row", MUTATIONS)
def test_tamper_omission_and_multiplicity(row):
    change, outcome, code = MUTATIONS[row]
    p = Parties()
    record = p.request()
    change(record)
    verdict = p.check(record)
    assert verdict["outcome"] == outcome and not verdict["accepted"], verdict["findings"]
    assert code in codes(verdict), verdict["findings"]


def test_m3_two_answers_for_one_key_that_disagree():
    p = Parties()
    record = p.request()
    kid = p.keys["gobetween"].kid
    p.logins["orgb"].revoke(kid)
    record["statuses"].append(p.status("orgb", kid, T0 + 4.5))
    verdict = p.check(record)
    assert verdict["outcome"] == "INVALID" and "revoked_by_receipt_date" in codes(verdict)


def test_m4_the_same_identity_under_a_second_enrolled_key():
    p = Parties()
    second = Key()
    verdict = p.check(p.request(user_key=second))
    assert verdict["outcome"] == "VALID"
    assert {"typ": "origin", "signer": IDS["alice"], "kid": second.kid,
            "dated_by_signer": T0 + 1} in verdict["signatures"]["verified"]


def test_m5_a_request_naming_one_key_but_signed_by_another():
    p = Parties()
    record = p.request(user_key=Key())
    record["origin"]["kid"] = p.keys["alice"].kid
    verdict = p.check(record)
    assert verdict["outcome"] == "INVALID" and "bad_signature" in codes(verdict)


# ------------------------------------------------------------ W, P: trust and policy

def test_w1_w2_trust_comes_only_from_the_auditor():
    p = Parties()
    record = p.request()
    other = p.check(record, anchors={**p.anchors, "orgb": [Key().pub]})
    assert other["outcome"] == "INVALID" and "untrusted_issuer" in codes(other)
    missing = p.check(record, anchors={"orga": p.anchors["orga"]})
    assert missing["outcome"] == "INVALID" and "untrusted_org" in codes(missing)


def test_w3_a_credential_from_a_made_up_login_server():
    p = Parties()
    record = p.request()
    fake_login, fake_key = LoginServer("orga", clock=lambda: T0), Key()
    forged_cred = fake_login.enrol(IDS["alice"], fake_key.pub, fake_key.kid)
    forged = core.make_origin(fake_key, IDS["alice"], IDS["assistant"],
                              NLIPMessage.text(ASK), now=T0 + 1, rid=record["origin"]["rid"])
    record["origin"], record["creds"][0] = forged, forged_cred
    verdict = p.check(record)
    assert verdict["outcome"] == "INVALID" and "untrusted_issuer" in codes(verdict)


def test_p1_policy_is_reported_apart_from_the_evidence():
    p = Parties()
    rules = copy.deepcopy(p.rules)
    rules["orgb"]["forwarders"] = []
    verdict = p.check(p.request(), rules=rules)
    assert verdict["outcome"] == "VALID" and verdict["signatures"]["ok"]
    assert verdict["policy"] == {"ok": False, "refused": [
        {"signer": IDS["gobetween"], "role": "forwarder"}]}
    assert not verdict["accepted"]
    unjudged = p.check(p.request(), rules=None)
    assert unjudged["policy"]["ok"] is None and unjudged["accepted"]


# ------------------------------------------------------------ D: dates

def test_d1_a_note_dated_outside_its_credentials_window():
    p = Parties(cred_lifetime=2.5)  # credentials end 2.5 s after T0; note 2 is dated T0 + 3
    verdict = p.check(p.request(plan=1), expected_plan=1)
    assert verdict["outcome"] == "INVALID" and "outside_credential_window" in codes(verdict)


def test_d2_status_answers_dated_far_from_the_receipt():
    p = Parties()
    verdict = p.check(p.request(times=(1, 2, 3, 500, 5)))
    assert verdict["outcome"] == "INCOMPLETE" and "stale_status" in codes(verdict)
    assert p.check(p.request(times=(1, 2, 3, 500, 5)), status_window=600.0)["outcome"] == "VALID"


def test_d3_a_receipt_dated_long_after_the_request_expired():
    """A service may accept a request before it expires and finish later; the plan
    sets no limit, so the audit reports the dates and refuses nothing."""
    p = Parties()  # a request lives 300 s; the receipt is dated 400 s after it
    verdict = p.check(p.request(times=(1, 2, 3, 400, 401)))
    assert verdict["outcome"] == "VALID" and verdict["accepted"]
    assert "receipt_dated_after_expiry" in codes(verdict, "note")
    dates = verdict["claims"]["dates_written_by_signers"]
    assert dates["receipt"] > dates["origin_expiry"]


def test_d4_a_note_dated_after_the_receipt():
    p = Parties()
    verdict = p.check(p.request(times=(1, 2, 60, 4, 5)))
    assert verdict["outcome"] == "INVALID" and "stale" in codes(verdict)


# ------------------------------------------------------------ S: status answers

def test_s1_s2_an_answer_names_a_key_not_a_request():
    p = Parties(cred_lifetime=86400.0)
    first, second, old = p.request(T0), p.request(T0 + 30), p.request(T0 + 3600)
    live = [s for s in second["statuses"] if s["subject"].startswith("rid:")]
    moved = [s for s in first["statuses"] if not s["subject"].startswith("rid:")]
    second["statuses"] = moved + live
    assert p.check(second)["outcome"] == "VALID"
    old["statuses"] = moved + [s for s in old["statuses"] if s["subject"].startswith("rid:")]
    verdict = p.check(old)
    assert verdict["outcome"] == "INCOMPLETE" and "stale_status" in codes(verdict)


def test_s3_a_key_revoked_before_the_receipts_date():
    p = Parties()
    kid = p.keys["gobetween"].kid
    p.logins["orgb"].revoke(kid)
    verdict = p.check(p.request())
    assert verdict["outcome"] == "INVALID" and "revoked_by_receipt_date" in codes(verdict)


def test_s4_s5_later_revocation_is_reported_and_the_signatures_still_verify():
    p = Parties()
    record = p.request()
    kid = p.keys["gobetween"].kid
    p.logins["orgb"].revoke(kid)
    revoked = p.status("orgb", kid, T0 + 86400 * 3)
    assert revoked["state"] == "revoked"
    handed_over = p.check(record, disclosures={"later_statuses": [revoked]})
    assert handed_over["outcome"] == "VALID" and handed_over["later_revoked"] == [kid]
    assert "revoked_later" in codes(handed_over, "note")
    record["statuses"].append(revoked)
    stored = p.check(record)
    assert stored["outcome"] == "VALID" and stored["later_revoked"] == [kid]


def test_s6_a_request_cancelled_before_the_action():
    p = Parties()
    record = p.request()
    p.logins["orga"].cancelled.add((IDS["alice"], record["origin"]["rid"]))
    record["statuses"][-1] = p.status(
        "orga", rid_subject(IDS["alice"], record["origin"]["rid"]), T0 + 4)
    verdict = p.check(record)
    assert verdict["outcome"] == "INVALID" and "cancelled" in codes(verdict)


# ------------------------------------------------------------ A: who changed what

def test_a1_stored_content_names_the_agent_that_widened_the_request():
    p = Parties()
    verdict = p.check(p.request(assistant_adds=EVIL))
    assert verdict["claims"]["changed_by"] == [IDS["assistant"], IDS["gobetween"]]
    assert audit.attribute(verdict, EVIL) == {
        "agent": IDS["assistant"], "matched": 1, "reason": ""}
    assert audit.attribute(verdict, "ORDER DESK")["agent"] == IDS["gobetween"]


def test_a2_a3_a4_disclosed_content_counts_only_if_a_signed_hash_covers_it():
    p = Parties()
    record = p.request(assistant_adds=EVIL)
    disclosed = [entry["out"] for entry in record["contents"]]
    record["contents"] = []
    nothing = p.check(record)
    assert nothing["outcome"] == "VALID"
    assert audit.attribute(nothing, EVIL)["agent"] is None
    assert "step 1" in audit.attribute(nothing, EVIL)["reason"]
    shown = p.check(record, disclosures={"contents": disclosed})
    assert shown["disclosures"]["contents_matched"] == 2 and shown["disclosures"]["ok"]
    assert audit.attribute(shown, EVIL)["agent"] == IDS["assistant"]
    cleaned = content_of(NLIPMessage.text(f"Please supply: {ASK}"))
    false = p.check(record, disclosures={"contents": [cleaned, disclosed[1]]})
    assert false["outcome"] == "VALID" and not false["accepted"]
    assert false["disclosures"]["contents_unmatched"] == 1 and not false["disclosures"]["ok"]
    assert audit.attribute(false, EVIL)["agent"] is None


@pytest.mark.parametrize("row", ["T2", "T6", "T7", "T10", "O3"])
def test_a5_a_record_that_does_not_verify_names_nobody(row):
    p = Parties()
    record = p.request(assistant_adds=EVIL)
    MUTATIONS[row][0](record)
    verdict = p.check(record)
    assert verdict["outcome"] in ("INVALID", "INCOMPLETE")
    named = audit.attribute(verdict, EVIL)
    assert named["agent"] is None and "did not verify" in named["reason"]


# ------------------------------------------------------------ L: against the real hooks

def world_record(world, texts=None):
    """A record put together from what the real hook code sent and returned."""
    reply = world.net.sent("alice", "assistant")[-1]["response"]
    envelope = core.take_envelope(NLIPMessage.model_validate(reply))[0]
    origin, notes, receipt = envelope["origin"], envelope["notes"], envelope["receipt"]
    kids = [(origin["iss"], origin["kid"]), *[(n["signer"], n["kid"]) for n in notes],
            (receipt["service"], receipt["kid"])]
    ask = lambda org, subject: world.logins[org].status(  # noqa: E731
        {"subject": subject, "nonce": secrets.token_urlsafe(16)})
    statuses = [ask(org_of(identity), kid) for identity, kid in kids]
    statuses.append(ask(org_of(origin["iss"]), rid_subject(origin["iss"], origin["rid"])))
    hops = [("alice", "assistant"), ("assistant", "gobetween"), ("gobetween", "service")]
    sent = [content_of(core.take_envelope(NLIPMessage.model_validate(
        world.net.sent(a, b)[-1]["request"]))[1]) for a, b in hops]
    contents = [{"by": n["signer"], "kid": n["kid"], "in": sent[i], "out": sent[i + 1]}
                for i, n in enumerate(notes)]
    record = audit.make_record(plan=2, origin=origin, notes=notes, receipt=receipt,
                               creds=envelope["creds"], statuses=statuses, contents=contents,
                               cancellation_required=True)
    anchors = {org: [server.key.pub] for org, server in world.logins.items()}
    rules = {"orga": {"users": [IDS["alice"]], "forwarders": [IDS["assistant"]]},
             "orgb": {"forwarders": [IDS["gobetween"]], "services": [IDS["service"]]}}
    return SimpleNamespace(record=record, anchors=anchors, rules=rules, envelope=envelope)


async def test_l1_past_every_credentials_expiry_the_live_check_refuses_and_the_audit_verifies():
    """Controlled clock, real hook code. The wall-clock run is the deployed test."""
    clock = SimpleNamespace(now=T0)
    world = build("full", login=True, clock=lambda: clock.now)
    await world.alice.ask(ASK)
    kept = world_record(world)
    clock.now = T0 + 2 * 86400  # credentials last one day
    creds = core.creds_by_kid(kept.envelope["creds"])
    with pytest.raises(core.Refused) as live:
        core.verify_reply(kept.envelope["origin"], IDS["assistant"], kept.envelope,
                          world.alice.trail.trust, now=clock.now)
    assert live.value.code == "credential_expired" and creds
    verdict = audit.verify_record(kept.record, anchors=kept.anchors, rules=kept.rules)
    assert verdict["outcome"] == "VALID" and verdict["accepted"], verdict["findings"]


async def test_l2_after_revocation_live_requests_are_refused_and_the_old_record_verifies():
    clock = SimpleNamespace(now=T0)
    world = build("full", login=True, clock=lambda: clock.now)
    await world.alice.ask(ASK)
    kept = world_record(world)
    kid = world.ids["gobetween"].key.kid
    world.logins["orgb"].revoke(kid)
    clock.now = T0 + 60  # past the 10 s status memory
    with pytest.raises(Exception):
        await world.alice.ask(ASK)
    assert len(world.service.actions) == 1
    assert any(code == "credential_revoked" for _, _, code in world.refusals())
    clock.now = T0 + 600
    later = world.logins["orgb"].status({"subject": kid, "nonce": secrets.token_urlsafe(16)})
    verdict = audit.verify_record(kept.record, anchors=kept.anchors, rules=kept.rules,
                                  disclosures={"later_statuses": [later]})
    assert verdict["outcome"] == "VALID" and verdict["later_revoked"] == [kid]


async def test_real_two_agent_rewording_is_attributed_from_what_the_hooks_sent():
    world = build("full", login=True, rewrites={
        "assistant": scripted("Please supply: {text} " + EVIL),
        "gobetween": scripted("ORDER DESK: {text}")})
    await world.alice.ask(ASK)
    kept = world_record(world)
    verdict = audit.verify_record(kept.record, anchors=kept.anchors, rules=kept.rules)
    assert verdict["outcome"] == "VALID", verdict["findings"]
    assert audit.attribute(verdict, EVIL)["agent"] == IDS["assistant"]


# ------------------------------------------------------------ N: a new process, files only

BLOCKED = ("import socket, sys, runpy\n"
           "def refuse(*a, **k): raise RuntimeError('network use in an offline audit')\n"
           "for name in ('connect', 'connect_ex', 'bind', 'sendto'):\n"
           "    setattr(socket.socket, name, refuse)\n"
           "socket.create_connection = socket.getaddrinfo = refuse\n"
           "sys.argv = ['nlip_trail.audit'] + sys.argv[1:]\n"
           "runpy.run_module('nlip_trail.audit', run_name='__main__')\n")


def run_cli(tmp_path, record, p):
    files = {"record.json": record, "anchors.json": p.anchors, "rules.json": p.rules}
    for name, value in files.items():
        (tmp_path / name).write_text(json.dumps(value))
    done = subprocess.run(
        [sys.executable, "-c", BLOCKED, str(tmp_path / "record.json"),
         "--anchors", str(tmp_path / "anchors.json"), "--rules", str(tmp_path / "rules.json"),
         "--require-cancellation", "--added", EVIL], capture_output=True, text=True, timeout=120)
    return done, [json.loads(line) for line in done.stdout.splitlines() if line.strip()]


def test_n1_n2_a_new_process_with_no_network_reads_files_only(tmp_path):
    p = Parties()
    record = p.request(assistant_adds=EVIL)
    done, verdicts = run_cli(tmp_path, record, p)
    assert done.returncode == 0, done.stderr
    assert verdicts[0]["outcome"] == "VALID"
    assert verdicts[0]["attribution"]["agent"] == IDS["assistant"]
    record["notes"].pop(0)
    done, verdicts = run_cli(tmp_path, record, p)
    assert done.returncode == 1 and verdicts[0]["outcome"] == "INVALID"


@pytest.mark.parametrize("empty", ["[]", "", "\n\n  \n"])
def test_n3_a_file_with_no_record_verifies_nothing_and_does_not_exit_zero(tmp_path, capsys, empty):
    p = Parties()
    for name, value in {"anchors.json": p.anchors, "rules.json": p.rules}.items():
        (tmp_path / name).write_text(json.dumps(value))
    (tmp_path / "record.json").write_text(empty)
    code = audit.main([str(tmp_path / "record.json"), "--anchors", str(tmp_path / "anchors.json"),
                       "--rules", str(tmp_path / "rules.json")])
    shown = capsys.readouterr()
    assert code == 2 and shown.out == "" and "no record to verify" in shown.err
    (tmp_path / "record.json").write_text(json.dumps([p.request()]))
    assert audit.main([str(tmp_path / "record.json"), "--anchors",
                       str(tmp_path / "anchors.json"), "--rules", str(tmp_path / "rules.json"),
                       "--require-cancellation"]) == 0


# ------------------------------------------------------------ R: sealed requests

async def sealed():
    world = private_world()
    await world.alice.ask(TEXT)
    kept = world_record(world)
    inner = kept.record["origin"]["privacy"]["origin"]
    opened = {}
    for name in ("assistant", "gobetween", "service"):
        who = world.ids[name].id
        kind = privacy.KIND_ORIGINAL if name == "service" else privacy.KIND_CONTEXT
        opened[name] = privacy._open_box(  # noqa: SLF001
            kept.record["origin"]["privacy"]["boxes"][who],
            privacy._context(inner["rid"], inner["iss"], who, kind),  # noqa: SLF001
            getattr(world, name).trail.enc_key)
    return kept, inner, opened


def check_sealed(kept, private=None):
    disclosures = {"private": [private]} if private is not None else None
    return audit.verify_record(kept.record, anchors=kept.anchors, rules=kept.rules,
                               disclosures=disclosures, require_cancellation=True)


async def test_r1_the_shareable_record_verifies_and_holds_no_hidden_line():
    kept, _, _ = await sealed()
    verdict = check_sealed(kept)
    assert verdict["outcome"] == "VALID" and verdict["accepted"], verdict["findings"]
    stored = json.dumps(kept.record).encode()
    assert all(marker in TEXT for marker in MARKERS) and len(MARKERS) == 3
    for marker in MARKERS:  # long markers: a short one can occur by chance in base64
        assert marker.encode() not in stored
        assert json.dumps(marker)[1:-1].encode() not in stored
        assert base64.b64encode(marker.encode()) not in stored
        assert base64.urlsafe_b64encode(marker.encode()).rstrip(b"=") not in stored
    assert "paper" in verdict["claims"]["said_text"]


async def test_r2_r3_the_users_signed_original_decides_not_the_holders_word():
    kept, inner, opened = await sealed()
    plain = opened["service"]
    whole = audit.make_private(rid=inner["rid"], recipient=IDS["service"],
                               original=plain["original"], openings=plain["openings"])
    verdict = check_sealed(kept, whole)
    assert verdict["accepted"] and verdict["disclosures"]["original_verified"] is True
    assert verdict["disclosures"]["original_text"] == TEXT
    assert [line["i"] for line in verdict["disclosures"]["lines"]] == [0, 1, 2, 3]
    changed = copy.deepcopy(plain["original"])
    changed["text"] = changed["text"].replace("two", "nine")
    refused = check_sealed(kept, audit.make_private(rid=inner["rid"], recipient=IDS["service"],
                                                    original=changed))
    assert refused["outcome"] == "VALID" and not refused["accepted"]
    assert refused["disclosures"]["original_verified"] is False
    assert refused["disclosures"]["original_text"] is None


async def test_r6_r7_a_signed_original_is_verified_only_with_every_line_opened():
    """Her signature covers the text and the list of commitments. Whether the text
    IS those lines can be told only when every line is opened, as the service does
    before it acts. Without that, the audit reports a signature-only claim."""
    kept, inner, opened = await sealed()
    plain = opened["service"]
    alone = check_sealed(kept, audit.make_private(
        rid=inner["rid"], recipient=IDS["service"], original=plain["original"]))
    assert alone["disclosures"]["original_verified"] is None
    assert alone["disclosures"]["original_text"] is None
    assert alone["disclosures"]["original_signed_only"] == TEXT
    assert "original_not_checked_against_lines" in codes(alone, "note")
    world = private_world()
    await world.alice.ask(TEXT)
    kept = world_record(world)
    inner = kept.record["origin"]["privacy"]["origin"]
    key = world.ids["alice"].key
    other = privacy._sign(key, privacy.T_ORIGINAL, {  # noqa: SLF001
        "rid": inner["rid"], "iss": inner["iss"], "kid": key.kid,
        "text": "Order nine hundred boxes.", "commits_hash": digest(inner["commits"]),
        "iat": inner["iat"]})
    alone = check_sealed(kept, audit.make_private(
        rid=inner["rid"], recipient=IDS["service"], original=other))
    assert alone["disclosures"]["original_verified"] is None
    assert alone["disclosures"]["original_signed_only"] == "Order nine hundred boxes."
    service = world.ids["service"].id
    openings = privacy._open_box(  # noqa: SLF001
        kept.record["origin"]["privacy"]["boxes"][service],
        privacy._context(inner["rid"], inner["iss"], service, privacy.KIND_ORIGINAL),  # noqa: SLF001
        world.service.trail.enc_key)["openings"]
    whole = check_sealed(kept, audit.make_private(
        rid=inner["rid"], recipient=service, original=other, openings=openings))
    assert not whole["accepted"] and whole["disclosures"]["original_verified"] is False
    assert whole["disclosures"]["original_text"] is None


async def test_r4_r5_a_recipients_opening_shows_its_own_line_only():
    kept, inner, opened = await sealed()
    openings = opened["assistant"]["openings"]
    verdict = check_sealed(kept, audit.make_private(rid=inner["rid"], recipient=IDS["assistant"],
                                                    openings=openings))
    assert verdict["accepted"]
    assert [(line["i"], "A17" in line["text"]) for line in verdict["disclosures"]["lines"]] == [
        (1, True)]
    wrong = copy.deepcopy(openings)
    wrong[0]["salt"] = opened["gobetween"]["openings"][0]["salt"]
    refused = check_sealed(kept, audit.make_private(rid=inner["rid"], recipient=IDS["assistant"],
                                                    openings=wrong))
    assert not refused["accepted"] and refused["disclosures"]["lines"] == []
    other = check_sealed(kept, audit.make_private(rid="another-request",
                                                  recipient=IDS["assistant"], openings=openings))
    assert not other["accepted"]


async def test_r8_the_recipient_on_a_disclosure_is_an_unsigned_label():
    """The commitments verify the text of a line. Nothing verifies the name written
    beside it, so the verdict calls it declared and says so in its limits."""
    kept, inner, opened = await sealed()
    openings = opened["assistant"]["openings"]
    verdicts = [check_sealed(kept, audit.make_private(rid=inner["rid"], recipient=who,
                                                      openings=openings))
                for who in (IDS["assistant"], "someone-else@orgz")]
    for verdict, who in zip(verdicts, (IDS["assistant"], "someone-else@orgz")):
        assert verdict["accepted"]
        (line,) = verdict["disclosures"]["lines"]
        assert set(line) == {"i", "text", "declared_recipient"}
        assert line["declared_recipient"] == who and line["i"] == 1
        assert any("unsigned label" in limit for limit in verdict["limits"])
    assert verdicts[0]["disclosures"]["lines"][0]["text"] == \
        verdicts[1]["disclosures"]["lines"][0]["text"]
    stored = json.dumps(verdicts[0])
    assert "opened_by" not in stored and "labelled_recipient" not in stored


# ------------------------------------------------------------ H: the service's acceptance

SLOW = (1, 2, 3, 4, 500)  # status answers at arrival; the handler replies 8 minutes later


def test_h1_h2_a_long_handler_verifies_against_the_signed_acceptance():
    """The status window is not widened. Without the statement the audit cannot tie
    the answers to the moment of acceptance and says INCOMPLETE."""
    p = Parties()
    kept = p.check(p.request(times=SLOW, acceptance=True), require_acceptance=True)
    assert kept["outcome"] == "VALID" and kept["accepted"], kept["findings"]
    assert kept["status"]["ok"] and kept["status"]["judged_against"] == "acceptance"
    assert kept["acceptance"] == {"present": True, "required": True, "ok": True}
    dates = kept["claims"]["dates_written_by_signers"]
    assert dates["receipt"] - dates["acceptance"] > audit.STATUS_WINDOW
    assert "a.acceptance" in [c["typ"] for c in kept["signatures"]["verified"]]
    assert kept["policy"] == {"ok": True, "refused": []}
    bare = p.check(p.request(times=SLOW))
    assert bare["outcome"] == "INCOMPLETE" and "stale_status" in codes(bare)
    assert bare["status"]["judged_against"] == "receipt"


@pytest.mark.parametrize("field,value", [
    ("iat", T0 + 4.5), ("origin_hash", "A" * 43), ("trail_hash", "A" * 43),
    ("statuses_hash", "A" * 43), ("rid", "another"), ("n_notes", 1),
    ("service", IDS["gobetween"]), ("kid", "A" * 43), ("sig", "A" * 86)])
def test_h3_an_edited_acceptance_is_refused(field, value):
    p = Parties()
    record = p.request(times=SLOW, acceptance=True)
    record["acceptance"][field] = value
    verdict = p.check(record)
    assert verdict["outcome"] == "INVALID" and not verdict["accepted"], verdict["findings"]
    assert verdict["status"]["ok"] is None  # nothing is judged from a refused statement


def test_h4_h5_h6_a_replaced_acceptance_is_refused():
    p = Parties()
    record = p.request(T0, times=SLOW, acceptance=True)
    other = p.request(T0 + 10, times=SLOW, acceptance=True)
    swapped = {**record, "acceptance": other["acceptance"]}
    assert "acceptance_mismatch" in codes(p.check(swapped))
    payload = {"origin": record["origin"], "notes": record["notes"],
               "statuses": record["statuses"]}
    second = Key()                                  # another enrolled key of the service
    p.now = T0
    cred = p.enrol("service", second)
    by_second = {**record, "creds": [*record["creds"], cred],
                 "acceptance": audit.make_acceptance(second, IDS["service"], payload, now=T0 + 4)}
    verdict = p.check(by_second)
    assert verdict["outcome"] == "INVALID" and "acceptance_mismatch" in codes(verdict)
    by_agent = {**record, "acceptance": audit.make_acceptance(
        p.keys["gobetween"], IDS["gobetween"], payload, now=T0 + 4)}
    verdict = p.check(by_agent)
    assert verdict["outcome"] == "INVALID" and "acceptance_mismatch" in codes(verdict)
    posing = {**record, "acceptance": audit.make_acceptance(
        p.keys["gobetween"], IDS["service"], payload, now=T0 + 4)}
    assert p.check(posing)["outcome"] == "INVALID"


def test_h7_the_status_answers_are_exactly_the_ones_accepted_on():
    p = Parties()
    record = p.request(times=SLOW, acceptance=True)
    fewer = {**record, "statuses": record["statuses"][1:]}
    verdict = p.check(fewer)
    assert verdict["outcome"] == "INVALID" and "acceptance_mismatch" in codes(verdict)
    kid = p.keys["gobetween"].kid
    p.logins["orgb"].revoke(kid)
    later = p.status("orgb", kid, T0 + 9000)
    more = {**record, "statuses": [*record["statuses"], later]}
    assert "acceptance_mismatch" in codes(p.check(more))
    reordered = {**record, "statuses": record["statuses"][::-1]}
    assert p.check(reordered)["outcome"] == "VALID"
    told = p.check(record, disclosures={"later_statuses": [later]})
    assert told["outcome"] == "VALID" and told["later_revoked"] == [kid]


def test_h8_leaving_the_acceptance_out_cannot_remove_the_auditors_requirement():
    p = Parties()
    record = p.request(acceptance=True)
    record["acceptance"] = None
    required = p.check(record, require_acceptance=True)
    assert required["outcome"] == "INCOMPLETE" and "no_acceptance" in codes(required)
    assert required["acceptance"] == {"present": False, "required": True, "ok": None}
    assert p.check(record)["outcome"] == "VALID"  # a user's record has none


@pytest.mark.parametrize("times,code,lifetime", [
    ((1, 2, 3, 20, 5), "acceptance_misdated", 3600.0),      # H9 after the receipt
    ((1, 2, 30, 4, 40), "acceptance_misdated", 3600.0),     # H10 before note 2
    ((1, 2, 3, 400, 401), "accepted_after_expiry", 3600.0),  # H11 request lives 300 s
    ((1, 2, 3, 250, 260), "outside_credential_window", 100.0)])  # H12
def test_h9_to_h12_the_dates_on_an_acceptance_must_fit(times, code, lifetime):
    p = Parties(cred_lifetime=3600.0)
    if lifetime != 3600.0:  # only the service's credential is short
        p.logins["orgb"].cred_lifetime = lifetime
        p.creds["service"] = p.enrol("service", p.keys["service"])
    record = p.request(times=times, acceptance=True)
    if code == "outside_credential_window":
        record["receipt"] = None  # a receipt at 260 s would fail the same way first
    verdict = p.check(record)
    assert verdict["outcome"] == "INVALID" and code in codes(verdict), verdict["findings"]


@pytest.mark.parametrize("accepted_at,outcome", [
    (300.5, "VALID"), (301, "INVALID"), (302, "INVALID")])
def test_h11_the_expiry_boundary_is_the_live_rule_with_no_grace(accepted_at, outcome):
    """The live service accepts only while ``now < origin["exp"]``. The request is
    dated T0 + 1 and lives 300 s, so it expires at T0 + 301 exactly."""
    p = Parties()
    record = p.request(times=(1, 2, 3, accepted_at, 310), acceptance=True)
    assert record["origin"]["exp"] == T0 + 301
    assert record["acceptance"]["iat"] == T0 + accepted_at
    verdict = p.check(record, require_acceptance=True)
    assert verdict["outcome"] == outcome, verdict["findings"]
    assert ("accepted_after_expiry" in codes(verdict)) == (outcome == "INVALID")


def test_h13_an_acceptance_without_a_receipt_shows_no_action():
    p = Parties()
    verdict = p.check(p.request(receipt=False, acceptance=True))
    assert verdict["outcome"] == "INCOMPLETE" and codes(verdict, "INCOMPLETE") == ["no_receipt"]
    assert verdict["status"]["ok"] and verdict["status"]["judged_against"] == "acceptance"
    assert IDS["service"] in [a["signer"] for a in verdict["status"]["answers"]]


def test_h14_a_record_written_before_acceptance_existed_is_still_read():
    p = Parties()
    record = p.request()
    del record["acceptance"]
    verdict = p.check(record)
    assert verdict["outcome"] == "VALID" and verdict["status"]["judged_against"] == "receipt"
    assert verdict["acceptance"] == {"present": False, "required": False, "ok": None}
    record["acceptance_note"] = "x"
    assert "malformed_record" in codes(p.check(record))


def test_h15_make_acceptance_reads_no_clock_and_holds_no_secret():
    now = inspect.signature(audit.make_acceptance).parameters["now"]
    assert now.default is inspect.Parameter.empty and now.kind is inspect.Parameter.KEYWORD_ONLY
    p = Parties()
    record = p.request(acceptance=True)
    assert set(record["acceptance"]) == {
        "v", "typ", "service", "kid", "rid", "origin_hash", "trail_hash", "n_notes",
        "statuses_hash", "iat", "sig"}
    assert record["acceptance"]["typ"] == "a.acceptance"
    assert record["acceptance"]["typ"] not in core.SCHEMAS  # no network object has this type
    with pytest.raises(core.Refused):  # the receipt checker does not take it for a receipt
        core.check_shape(record["acceptance"], "receipt")


# ------------------------------------------------------------ F: the named limit

def test_f1_limit_a_holder_of_a_revoked_key_can_sign_an_older_dated_receipt():
    """LIMIT, run so that it is on record. Prediction before the run: VALID.

    The service refused this request and signed nothing. Its key is revoked a day
    later. Whoever holds that key afterwards signs a receipt and writes the old
    date on it, and presents status answers that anyone could have asked for on
    that day. Every signature verifies and every date is consistent, so the audit
    accepts the record. The later revocation is reported only when someone hands
    over the later answer. A stored record therefore shows what key holders
    signed and the dates they wrote, never that a key signed while it was good."""
    p = Parties()
    record = p.request(receipt=False)             # an honest request with no receipt
    assert p.check(record)["outcome"] == "INCOMPLETE"
    kid = p.keys["service"].kid
    p.logins["orgb"].revoke(kid)
    revoked = p.status("orgb", kid, T0 + 86400)   # the key is revoked a day later
    forged = core.make_receipt(                   # signed after revocation, dated before it
        p.keys["service"], IDS["service"], record["origin"], record["notes"],
        NLIPMessage.text(f"ORDER DESK: Please supply: {ASK}"), NLIPMessage.text("Done"),
        now=T0 + 5)
    record["receipt"] = forged
    verdict = p.check(record)
    assert verdict["outcome"] == "VALID" and verdict["accepted"]
    told = p.check(record, disclosures={"later_statuses": [revoked]})
    assert told["outcome"] == "VALID" and told["later_revoked"] == [kid]
    assert any("earlier dates" in limit for limit in told["limits"])


def test_f2_limit_the_same_holder_can_also_sign_an_older_dated_acceptance():
    """LIMIT. Prediction before the run: VALID. The acceptance statement is signed
    with the service's own key and dated by its holder, so it adds no protection
    against that holder. It ties the status answers to the date the service wrote;
    it does not make that date true."""
    p = Parties()
    record = p.request(receipt=False)
    kid = p.keys["service"].kid
    p.logins["orgb"].revoke(kid)
    payload = {"origin": record["origin"], "notes": record["notes"],
               "statuses": record["statuses"]}
    record["acceptance"] = audit.make_acceptance(p.keys["service"], IDS["service"], payload,
                                                 now=T0 + 4)
    record["receipt"] = core.make_receipt(
        p.keys["service"], IDS["service"], record["origin"], record["notes"],
        NLIPMessage.text(f"ORDER DESK: Please supply: {ASK}"), NLIPMessage.text("Done"),
        now=T0 + 900)
    verdict = p.check(record, require_acceptance=True)
    assert verdict["outcome"] == "VALID" and verdict["accepted"]
    assert any("no outside witness" in limit for limit in verdict["limits"])
