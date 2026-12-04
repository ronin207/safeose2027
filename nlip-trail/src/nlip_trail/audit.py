"""Later, offline audit of one stored trail record. No network and no clock.

Serves memo.md lines 29 and 46: the trail is "a reliable record" and "verifiable
evidence for audits and later behaviour checks". Until 22 November 2026 nothing
signed was kept after a request, and the live checks refuse an expired or revoked
credential, so the record could not be checked later. This module checks a stored
record without the live acceptance rules.

What a verdict reports, each part separately:

signatures  every signed object verifies under the key its credential names, and
            every credential verifies under a login-server key THE AUDITOR SUPPLIES
chain       the objects form one unbroken chain from the user's request to the
            content the receipt says was acted on (``core.verify_trail``'s rules)
status      plan 2 only: for every signer, a login-server-signed answer "good"
            dated near the receipt
policy      whether the auditor's own rules allow each signer in its role
disclosures content or private openings handed to the auditor match what was signed

Where time comes from. The verifier takes no clock. Every time it compares is
written inside the evidence, and each comparison is one of two kinds:

- two signed fields: nothing is dated after the receipt; no note before the
  request. The plan sets no limit on how long a service may take after accepting
  a request, so a receipt dated after the request's expiry is reported, not refused
- a signed field against a bound a login server signed: an object's date inside
  its signer's credential window; a status answer within ``status_window`` of
  the receipt

What a verdict does not say. Every date is a claim by whoever signed it. A
verdict never means "this was signed while the key was good": it means the
signatures verify, the dates the signers wrote are consistent with one another,
and a login server stated the key was good at the date that server wrote. Whoever
holds a signing key can write an earlier date, during the key's life or after
its revocation, and present a status answer obtained at that earlier date; this
module accepts such a record (tests/test_audit_offline.py, the forged-record
case). It also cannot show an event nobody recorded, a record that was never
stored, or anything about a key or login server that was compromised.

The decision time. The live service fetches status answers when a request
arrives and dates its receipt when it replies; a handler may take any time in
between. So that the audit does not have to guess, the service may store a signed
acceptance statement (``make_acceptance``): its own key over the request, the
trail, the exact status answers it held and the date it wrote on arrival. It is
kept locally with the record and is never sent on the network. When present, the
status answers are judged against that date and must be exactly the ones the
statement names. It is one more claim by the service's key holder, dated by that
holder like the receipt; it is no outside witness of time.

Trust comes only from the caller: ``anchors``, ``rules``, ``expected_plan``,
``require_cancellation`` and ``require_acceptance``. A record that carries its own
keys or rules is refused as malformed. A record's ``plan`` and
``cancellation_required`` fields are written by whoever stored it and are signed
by nobody, so they never decide what is required: editing them, or leaving the
acceptance statement out, cannot remove a requirement the auditor set.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from nlip_sdk import NLIPMessage

from . import core, privacy
from .core import Json, Key, Refused, b64d, b64e, digest, org_of

AUDIT_VERSION = 1
KIND, KIND_PRIVATE = "nlip-audit", "nlip-audit-private"
# The live rule: a status answer is used for at most 10 s after it arrives
# (acceptance rule 8) and is refused if its own date is more than 60 s from the
# asker's clock (login.Directory.refresh).
STATUS_WINDOW = 70.0

VALID, INCOMPLETE, INVALID, NOTHING = "VALID", "INCOMPLETE", "INVALID", "NOTHING_AUDITABLE"
# A record written before the acceptance statement existed has no "acceptance"
# key; both shapes are read, and no other key is.
_BASE_KEYS = {"v", "kind", "plan", "origin", "notes", "receipt", "creds", "statuses",
              "contents", "cancellation_required"}
_RECORD_KEYS = _BASE_KEYS | {"acceptance"}
# The acceptance statement is signed like every other object here (Ed25519 over a
# prefix that names the type, then the canonical body), under a type no network
# object uses, so it cannot be taken for a receipt, a note or a proof.
T_ACCEPTANCE = "a.acceptance"
_ACCEPTANCE_FIELDS: dict[str, tuple[type, ...]] = {
    "service": (str,), "kid": (str,), "rid": (str,), "origin_hash": (str,),
    "trail_hash": (str,), "n_notes": (int,), "statuses_hash": (str,), "iat": (int, float)}
_ROLE_OF = {**core.ROLE_OF, T_ACCEPTANCE: "service"}
_CONTENT_KEYS = {"by", "kid", "in", "out"}
_PRIVATE_KEYS = {"v", "kind", "rid", "recipient", "original", "openings"}
_DISCLOSURE_KEYS = {"contents", "private", "later_statuses"}
# Missing evidence leaves a claim unchecked; it does not make the record false.
_INCOMPLETE_CODES = {"no_credential"}
LIMITS = [
    "Every date is a claim by its signer; no party outside the signers and login "
    "servers vouches for when anything was signed.",
    "A status answer names a key, not a request, and anyone may ask for one; it "
    "shows what the login server stated at the date that server wrote.",
    "A holder of a signing key can produce a record with earlier dates that this "
    "check accepts, including after the key is revoked.",
    "Nothing here shows an event that was not recorded or a record that was not kept.",
    "Per-hop sender proofs and sessions are not part of a record.",
    "A service's acceptance statement is dated by the service's own key holder, as "
    "its receipt is; it is no outside witness of time.",
    "The recipient named on a private disclosure is the holder's own unsigned label; "
    "the commitments verify the text of a line, not who decrypted it.",
]


# ---------------------------------------------------------------- records

def make_record(*, plan: int, origin: Json | None, notes: list[Json], receipt: Json | None,
                creds: list[Json], statuses: list[Json], contents: list[Json],
                cancellation_required: bool = False, acceptance: Json | None = None) -> Json:
    """The shareable record. ``contents`` holds the exact content objects a signer
    received and sent (``core.content_of``), which is what a note's hashes cover;
    a bare string cannot be checked against them."""
    return _shape_record({
        "v": AUDIT_VERSION, "kind": KIND, "plan": plan, "origin": origin, "notes": list(notes),
        "receipt": receipt, "creds": list(creds), "statuses": list(statuses),
        "contents": list(contents), "cancellation_required": cancellation_required,
        "acceptance": acceptance})


def statuses_hash(statuses: list[Json]) -> str:
    """One hash of a set of signed status answers, whatever order they are stored in."""
    return digest(sorted(digest(answer) for answer in statuses))


def make_acceptance(key: Key, service: str, payload: Json, *, now: float) -> Json:
    """The acting service's signed statement of what it accepted and when, made on
    arrival, after it has its status answers and before its handler runs.
    ``payload`` carries ``origin``, ``notes`` and ``statuses`` (other keys are
    ignored). ``now`` is the clock reading the service used for its arrival checks;
    there is no default, because this module reads no clock."""
    origin, notes = payload["origin"], list(payload.get("notes") or [])
    statement = {"v": core.VERSION, "typ": T_ACCEPTANCE, "service": service, "kid": key.kid,
                 "rid": origin["rid"], "origin_hash": digest(origin),
                 "trail_hash": digest([digest(n) for n in notes]), "n_notes": len(notes),
                 "statuses_hash": statuses_hash(list(payload.get("statuses") or [])),
                 "iat": now}
    statement["sig"] = b64e(key._private.sign(core._signing_input(statement)))  # noqa: SLF001
    return _shape_acceptance(statement)


def _shape_acceptance(statement: Any) -> Json:
    if not isinstance(statement, dict) \
            or set(statement) != set(_ACCEPTANCE_FIELDS) | {"v", "typ", "sig"}:
        raise Refused("malformed", "acceptance has wrong fields")
    if statement["v"] != core.VERSION or type(statement["v"]) is not int \
            or statement["typ"] != T_ACCEPTANCE or not isinstance(statement["sig"], str):
        raise Refused("malformed", "acceptance version, type or signature")
    for name, kinds in _ACCEPTANCE_FIELDS.items():
        if not isinstance(statement[name], kinds) or isinstance(statement[name], bool):
            raise Refused("malformed", f"acceptance.{name} has wrong type")
    return statement


def make_private(*, rid: str, recipient: str, original: Json | None = None,
                 openings: list[Json] | None = None) -> Json:
    """Kept apart from the shareable record: it holds hidden lines in the clear.
    ``recipient`` is the party that opened them; ``original`` is the user's signed
    ``p.original``; ``openings`` are ``{"i", "salt", "text"}`` in increasing line
    order."""
    return _shape_private({"v": AUDIT_VERSION, "kind": KIND_PRIVATE, "rid": rid,
                           "recipient": recipient, "original": original,
                           "openings": list(openings or [])})


def _shape_record(record: Any) -> Json:
    if not isinstance(record, dict) or set(record) not in (_BASE_KEYS, _RECORD_KEYS):
        raise Refused("malformed_record", "record has wrong fields")
    if record.get("acceptance") is not None and not isinstance(record["acceptance"], dict):
        raise Refused("malformed_record", "acceptance must be one object or null")
    if record["v"] != AUDIT_VERSION or type(record["v"]) is not int or record["kind"] != KIND:
        raise Refused("malformed_record", "version or kind")
    if type(record["plan"]) is not int or record["plan"] not in (1, 2):
        raise Refused("malformed_record", "plan must be 1 or 2")
    if type(record["cancellation_required"]) is not bool:
        raise Refused("malformed_record", "cancellation_required")
    for name in ("origin", "receipt"):
        if record[name] is not None and not isinstance(record[name], dict):
            raise Refused("malformed_record", f"{name} must be one object or null")
    for name in ("notes", "creds", "statuses", "contents"):
        value = record[name]
        if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
            raise Refused("malformed_record", f"{name} must be a list of objects")
    if len(record["notes"]) > core.MAX_NOTES or len(record["creds"]) > core.MAX_NOTES + 3:
        raise Refused("malformed_record", "too many notes or credentials")
    for entry in record["contents"]:
        if set(entry) != _CONTENT_KEYS or not isinstance(entry["by"], str) \
                or not isinstance(entry["kid"], str) or not isinstance(entry["in"], dict) \
                or not isinstance(entry["out"], dict):
            raise Refused("malformed_record", "content entry")
    return record


def _shape_private(private: Any) -> Json:
    if not isinstance(private, dict) or set(private) != _PRIVATE_KEYS:
        raise Refused("malformed", "private record has wrong fields")
    if private["v"] != AUDIT_VERSION or type(private["v"]) is not int \
            or private["kind"] != KIND_PRIVATE or not isinstance(private["rid"], str) \
            or not isinstance(private["recipient"], str):
        raise Refused("malformed", "private record version, kind, request id or recipient")
    if private["original"] is not None and not isinstance(private["original"], dict):
        raise Refused("malformed", "original must be one object or null")
    if not isinstance(private["openings"], list):
        raise Refused("malformed", "openings must be a list")
    return private


# ---------------------------------------------------------------- keys, without a clock

def _anchor_keys(anchors: Any, org: str) -> list[str]:
    value = anchors.get(org) if isinstance(anchors, dict) else None
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return value
    return []


def _login_key(anchors: Any, org: str, iss_kid: str) -> str:
    """The supplied login-server key with this id, or refuse."""
    supplied = _anchor_keys(anchors, org)
    if not supplied:
        raise Refused("untrusted_org", org)
    for pub in supplied:
        if core._thumb(b64d(pub)) == iss_kid:  # noqa: SLF001
            return pub
    raise Refused("untrusted_issuer", org)


class _Keys:
    """Stands where ``core.Trust`` stands in ``core.verify_trail``, with the live
    acceptance rules removed: no clock, no status lookup, no rules. A key is taken
    from a credential in the record only if a supplied login-server key signed it,
    and the object's own date must lie inside that credential's signed window."""

    def __init__(self, anchors: Any, creds: dict[str, Json]) -> None:
        self.anchors, self.creds = anchors, creds
        self.claims: list[Json] = []

    def resolve(self, identity: str, kid: str, dated: float) -> str:
        cred = self.creds.get(kid)
        if cred is None:
            raise Refused("no_credential", identity)
        org = org_of(identity)
        if cred["sub"] != identity or cred["org"] != org or cred["kid"] != kid:
            raise Refused("credential_mismatch", identity)
        core.verify_sig(cred, _login_key(self.anchors, org, cred["iss_kid"]), cred["iss_kid"])
        if core._thumb(b64d(cred["pub"])) != kid:  # noqa: SLF001
            raise Refused("bad_key", "credential key does not match its id")
        if not (cred["iat"] - core.MAX_SKEW <= dated < cred["exp"]):
            raise Refused("outside_credential_window",
                          f"{identity}: dated outside the window its login server signed")
        return cred["pub"]

    def verify(self, obj: Json, typ: str, identity_field: str, creds: Any = None,
               now: Any = None) -> Json:
        """Same call shape as ``core.Trust.verify``; ``creds`` and ``now`` are ignored."""
        core.check_shape(obj, typ)
        pub = self.resolve(obj[identity_field], obj["kid"], obj["iat"])
        core.verify_sig(obj, pub, obj["kid"])
        self.claims.append({"typ": typ, "signer": obj[identity_field], "kid": obj["kid"],
                            "dated_by_signer": obj["iat"]})
        return obj


# ---------------------------------------------------------------- the check

def verify_record(record: Any, *, anchors: Any, rules: Any = None, disclosures: Any = None,
                  status_window: float = STATUS_WINDOW, expected_plan: int = 2,
                  require_cancellation: bool = False, require_acceptance: bool = False) -> Json:
    """Audit one record. ``anchors``: ``{organisation: [login public key, ...]}``.
    ``expected_plan``: 2 requires a login-server status answer for every signer, 1
    does not. ``require_cancellation``: also require the answer that the request
    was still live (the acting service keeps it; the user's app does not).
    ``require_acceptance``: also require the service's signed acceptance statement
    (a service's record has one; a user's record and an older record do not).
    ``rules``: a party's rules table, ``{organisation: {"users": [...], "forwarders":
    [...], "services": [...]}}``, or None to leave policy unjudged. ``disclosures``:
    ``{"contents": [content object, ...], "private": [private record, ...],
    "later_statuses": [signed status, ...]}``, every key optional."""
    findings: list[Json] = []

    def find(level: str, code: str, detail: str = "") -> None:
        findings.append({"level": level, "code": code, "detail": detail})

    def refused(error: Refused, level: str | None = None) -> None:
        find(level or (INCOMPLETE if error.code in _INCOMPLETE_CODES else INVALID),
             error.code, error.detail)

    verdict: Json = {
        "outcome": INVALID, "accepted": False,
        "signatures": {"ok": False, "verified": []}, "chain": {"ok": False},
        "status": {"required": False, "ok": None, "judged_against": None, "answers": []},
        "acceptance": {"present": False, "required": require_acceptance, "ok": None},
        "policy": {"ok": None, "refused": []},
        "disclosures": {"ok": None, "contents_matched": 0, "contents_unmatched": 0,
                        "original_verified": None, "original_text": None,
                        "original_signed_only": None, "lines": []},
        "claims": {}, "steps": [], "later_revoked": [], "findings": findings, "limits": LIMITS}

    def finish() -> Json:
        levels = {f["level"] for f in findings}
        if verdict["outcome"] != NOTHING:
            verdict["outcome"] = (INVALID if INVALID in levels
                                  else INCOMPLETE if INCOMPLETE in levels else VALID)
        verdict["accepted"] = (verdict["outcome"] == VALID
                               and verdict["policy"]["ok"] is not False
                               and verdict["disclosures"]["ok"] is not False)
        return verdict

    try:
        _shape_record(record)
        if isinstance(disclosures, dict) and set(disclosures) - _DISCLOSURE_KEYS:
            raise Refused("malformed", "disclosures have unknown fields")
    except Refused as error:
        refused(error)
        return finish()
    disclosures = disclosures if isinstance(disclosures, dict) else {}
    origin, notes, receipt = record["origin"], record["notes"], record["receipt"]
    verdict["acceptance"]["present"] = record.get("acceptance") is not None
    statement = None
    if expected_plan not in (1, 2):
        raise ValueError("expected_plan must be 1 or 2")
    if record["plan"] != expected_plan:
        find("note", "plan_label_differs",
             f"record is labelled plan {record['plan']}; judged as plan {expected_plan}")
    if origin is None:
        verdict["outcome"] = NOTHING
        find("note", "no_origin", "no user-signed request: nothing here can be audited")
        return finish()

    # ---- signatures and chain: the first failure ends this part
    keys = _Keys(anchors, {})
    try:
        keys.creds = core.creds_by_kid(record["creds"])
        # The request's own signature first, so a changed or forged request is
        # reported as that and not as a receipt about something else.
        keys.verify(origin, "origin", "iss")
        if receipt is not None:
            keys.verify(receipt, "receipt", "service")
            if receipt["rid"] != origin.get("rid") or receipt["origin_hash"] != digest(origin):
                raise Refused("wrong_origin", "receipt is about another request")
            if (receipt["n_notes"] != len(notes)
                    or receipt["trail_hash"] != digest([digest(n) for n in notes])):
                raise Refused("trail_mismatch", "notes differ from the trail the receipt names")
            core.verify_trail(origin, notes, keys.creds, keys,  # type: ignore[arg-type]
                              final_aud=receipt["service"], final_hash=digest(receipt["acted"]),
                              last_sender=None, now=receipt["iat"], check_expiry=False)
        else:
            last = notes[-1] if notes else None
            dated = [n.get("iat", 0) for n in notes] + [origin.get("iat", 0)]
            core.verify_trail(origin, notes, keys.creds, keys,  # type: ignore[arg-type]
                              final_aud=last["out_aud"] if last else origin["aud"],
                              final_hash=last["out_hash"] if last else digest(origin["content"]),
                              last_sender=None, now=max(dated), check_expiry=False)
        _privacy_structure(origin, receipt, keys)
        statement = _acceptance(record, origin, notes, receipt, keys)
    except Refused as error:
        refused(error)
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        find(INVALID, "malformed", type(error).__name__)
    seen: set[tuple[str, str, str]] = set()   # the request is verified twice above
    verdict["signatures"]["verified"] = [
        claim for claim in keys.claims
        if (key := (claim["typ"], claim["signer"], claim["kid"])) not in seen
        and not seen.add(key)]
    chain_ok = not [f for f in findings if f["level"] in (INVALID, INCOMPLETE)]
    verdict["signatures"]["ok"] = verdict["chain"]["ok"] = chain_ok
    if receipt is None and chain_ok:
        find(INCOMPLETE, "no_receipt", "no service-signed receipt: nothing shows an action")
    if not chain_ok:
        return finish()

    signers = [(origin["iss"], origin["kid"]), *[(n["signer"], n["kid"]) for n in notes]]
    if receipt is not None:
        signers.append((receipt["service"], receipt["kid"]))
    elif statement is not None:
        signers.append((statement["service"], statement["kid"]))
    if statement is not None:
        verdict["acceptance"]["ok"] = True
    elif require_acceptance:
        find(INCOMPLETE, "no_acceptance",
             "no signed acceptance statement: the status answers cannot be tied to the "
             "moment the service accepted the request")
    # The date the status answers are judged against: the service's signed arrival
    # date when it kept one, otherwise the date on its receipt. Both are its claims.
    decided, basis = ((statement["iat"], "acceptance") if statement is not None
                      else (receipt["iat"], "receipt") if receipt is not None else (None, None))
    verdict["status"]["judged_against"] = basis
    verdict["claims"] = {
        "rid": origin["rid"], "user": origin["iss"], "said": origin["content"],
        "path": [s for s, _ in signers],
        "changed_by": [n["signer"] for n in notes if n["changed"]],
        "service": receipt["service"] if receipt else None,
        "acted": receipt["acted"] if receipt else None,
        "unchanged": (digest(receipt["acted"]) == digest(origin["content"])) if receipt else None,
        "dates_written_by_signers": {
            "origin": origin["iat"], "origin_expiry": origin["exp"],
            "acceptance": statement["iat"] if statement is not None else None,
            "receipt": receipt["iat"] if receipt else None}}
    if receipt is not None and receipt["iat"] >= origin["exp"]:
        find("note", "receipt_dated_after_expiry",
             "the receipt is dated after the request's expiry; the plan sets no limit on "
             "how long an accepted request may take")

    # ---- status, policy, contents, private disclosures: each reports on its own
    _status(record, signers, origin, decided, anchors, disclosures, status_window,
            expected_plan == 2, require_cancellation, verdict, find)
    _policy(verdict["signatures"]["verified"], rules, verdict)
    _contents(record, origin, notes, receipt, disclosures, verdict, find)
    _private(origin, keys, disclosures, verdict, find)
    return finish()


def _privacy_structure(origin: Json, receipt: Json | None, keys: _Keys) -> None:
    """What every party on the path checks about a sealed request, minus its clock:
    the bundle's own date is handed to ``check_bundle`` so its window test is empty.
    The date itself is checked against the credential window by ``_Keys``."""
    if "privacy" not in origin:
        if receipt is not None and "privacy_hash" in receipt:
            raise Refused("privacy_receipt_mismatch", "unexpected privacy assertion")
        return
    bundle = origin["privacy"]
    inner = bundle.get("origin") if isinstance(bundle, dict) else None
    if not isinstance(inner, dict) or not isinstance(inner.get("iat"), (int, float)):
        raise Refused("malformed", "privacy bundle")
    pub = keys.resolve(origin["iss"], origin["kid"], inner["iat"])
    privacy.check_bundle(bundle, pub, now=inner["iat"])
    if any(inner[k] != origin[k] for k in ("rid", "iss", "kid", "aud", "iat", "exp")):
        raise Refused("privacy_origin_mismatch")
    if core.content_of(NLIPMessage.text(privacy.open_public(bundle))) != origin["content"]:
        raise Refused("privacy_origin_mismatch", "public text differs")
    if receipt is not None and (receipt.get("privacy_hash") != privacy.manifest_hash(inner)
                                or receipt["service"] != inner["service"]):
        raise Refused("privacy_receipt_mismatch")


def _acceptance(record: Json, origin: Json, notes: list[Json], receipt: Json | None,
                keys: _Keys) -> Json | None:
    """The service's signed arrival statement, if the record has one: its signature
    and credential window, that it is by the service and key of the receipt, and
    that it names exactly this request, this trail and these status answers. Its
    date must not precede a note it accepts, must fall before the request expired
    (the live arrival rule) and must not follow the receipt."""
    statement = record.get("acceptance")
    if statement is None:
        return None
    _shape_acceptance(statement)
    last = notes[-1] if notes else None
    service = receipt["service"] if receipt is not None else (
        last["out_aud"] if last else origin["aud"])
    # Who it claims to be by, before its key is looked up: a statement naming
    # another party or another key is a mismatch, not a missing credential.
    if statement["service"] != service or (receipt is not None
                                           and statement["kid"] != receipt["kid"]):
        raise Refused("acceptance_mismatch", "not by the service and key of the receipt")
    pub = keys.resolve(statement["service"], statement["kid"], statement["iat"])
    core.verify_sig(statement, pub, statement["kid"])
    keys.claims.append({"typ": T_ACCEPTANCE, "signer": statement["service"],
                        "kid": statement["kid"], "dated_by_signer": statement["iat"]})
    if statement["rid"] != origin["rid"] or statement["origin_hash"] != digest(origin):
        raise Refused("acceptance_mismatch", "about another request")
    if statement["n_notes"] != len(notes) \
            or statement["trail_hash"] != digest([digest(n) for n in notes]):
        raise Refused("acceptance_mismatch", "about another trail")
    if statement["statuses_hash"] != statuses_hash(record["statuses"]):
        raise Refused("acceptance_mismatch",
                      "the stored status answers are not the ones it accepted on")
    if statement["iat"] < max([origin["iat"], *[n["iat"] for n in notes]]) - core.MAX_SKEW:
        raise Refused("acceptance_misdated", "dated before a note it accepts")
    # Exactly the live arrival rule (``now < origin["exp"]``), with no grace: the
    # service wrote this date from its own clock, the one it judged expiry by.
    if statement["iat"] >= origin["exp"]:
        raise Refused("accepted_after_expiry", "dated at or after the request's expiry")
    if receipt is not None and statement["iat"] > receipt["iat"] + core.MAX_SKEW:
        raise Refused("acceptance_misdated", "dated after the receipt")
    return statement


def _checked_statuses(statuses: Any, anchors: Any) -> tuple[list[Json], list[Refused]]:
    good, bad = [], []
    for answer in statuses if isinstance(statuses, list) else []:
        try:
            core.check_shape(answer, "status")
            core.verify_sig(answer, _login_key(anchors, answer["org"], answer["iss_kid"]),
                            answer["iss_kid"])
            good.append(answer)
        except Refused as error:
            bad.append(error)
    return good, bad


def _status(record: Json, signers: list[tuple[str, str]], origin: Json, decided: float | None,
            anchors: Any, disclosures: Json, window: float, required: bool,
            cancellation: bool, verdict: Json, find: Any) -> None:
    """Plan 2: what each signer's login server stated about its key near ``decided``,
    the date the service wrote on its acceptance statement or, without one, on its
    receipt. A "revoked" answer carries no time of revocation, so one dated up to
    that date (plus the window) refuses, and one dated later is only reported."""
    answers, bad = _checked_statuses(record["statuses"], anchors)
    for error in bad:
        find(INVALID, "bad_status", f"{error.code} {error.detail}".strip())
    later, bad_later = _checked_statuses(disclosures.get("later_statuses", []), anchors)
    if bad_later:
        verdict["disclosures"]["ok"] = False
        find("note", "later_status_rejected", f"{len(bad_later)} did not verify")
    state = verdict["status"]
    state["required"] = required
    if not required and not answers and not later:
        return
    ok = not bad

    def near(answer: Json) -> bool:
        return decided is not None and abs(answer["iat"] - decided) <= window

    wanted = [(org_of(identity), kid, identity) for identity, kid in dict.fromkeys(signers)]
    for org, kid, identity in wanted:
        mine = [a for a in answers if a["org"] == org and a["subject"] == kid]
        after = [a for a in [*mine, *[x for x in later if x["org"] == org and x["subject"] == kid]]
                 if decided is not None and a["iat"] > decided + window]
        if any(a["state"] == "revoked" for a in after):
            verdict["later_revoked"].append(kid)
            find("note", "revoked_later",
                 f"{identity}: a later answer says revoked; the signatures still verify")
        early = [a for a in mine if a not in after]
        states = {a["state"] for a in early if near(a)}
        state["answers"].append({"signer": identity, "kid": kid, "near_receipt": sorted(states),
                                 "dated_by_login_server": [a["iat"] for a in early if near(a)]})
        if any(a["state"] == "revoked" for a in early):
            ok = False
            find(INVALID, "revoked_by_receipt_date",
                 f"{identity}: login server said revoked at or before the receipt's date")
        elif states - {"good"}:
            ok = False
            find(INVALID, "status_not_good", f"{identity}: {sorted(states)}")
        elif not states and required:
            ok = False
            find(INCOMPLETE, "stale_status" if mine else "no_status",
                 f"{identity}: no login-server answer dated near the receipt")
    subject = f"rid:{origin['iss']}:{origin['rid']}"
    asked = [a for a in answers if a["org"] == org_of(origin["iss"]) and a["subject"] == subject]
    if any(a["state"] == "cancelled" for a in asked
           if decided is None or a["iat"] <= decided + window):
        ok = False
        find(INVALID, "cancelled", "the user's login server said this request was cancelled")
    elif cancellation and not any(a["state"] == "live" and near(a) for a in asked):
        ok = False
        find(INCOMPLETE, "no_cancellation_status",
             "no answer near the receipt saying the request was still live")
    state["ok"] = ok if (required or answers) else None


def _policy(claims: list[Json], rules: Any, verdict: Json) -> None:
    """The auditor's decision, kept apart from whether the evidence verifies."""
    if not isinstance(rules, dict):
        return
    refused = []
    for claim in claims:
        role = _ROLE_OF[claim["typ"]]
        allowed = (rules.get(org_of(claim["signer"])) or {}).get(role + "s", [])
        if claim["signer"] not in allowed and "*" not in allowed:
            refused.append({"signer": claim["signer"], "role": role})
    verdict["policy"] = {"ok": not refused, "refused": refused}


def text_of(content: Any) -> str | None:
    """The text a content object carries, for showing and for ``attribute``."""
    if not isinstance(content, dict) or not isinstance(content.get("parts"), list):
        return None
    return " ".join(str(part.get("content")) for part in content["parts"]
                    if isinstance(part, dict) and part.get("format") == "text")


def _contents(record: Json, origin: Json, notes: list[Json], receipt: Json | None,
              disclosures: Json, verdict: Json, find: Any) -> None:
    """Content is evidence only where its hash is one a signer signed."""
    known: dict[str, Json] = {digest(origin["content"]): origin["content"]}
    if receipt is not None:
        known[digest(receipt["acted"])] = receipt["acted"]
    by_signer = {(n["signer"], n["kid"]): n for n in notes}
    for entry in record["contents"]:
        note = by_signer.get((entry["by"], entry["kid"]))
        if note is not None:
            if digest(entry["in"]) != note["in_hash"] or digest(entry["out"]) != note["out_hash"]:
                find(INVALID, "content_mismatch",
                     f"{entry['by']}: stored content is not what its note signed")
                continue
        elif receipt is not None and (entry["by"], entry["kid"]) == (receipt["service"],
                                                                     receipt["kid"]):
            if digest(entry["in"]) != digest(receipt["acted"]) \
                    or digest(entry["out"]) != receipt["result_hash"]:
                find(INVALID, "content_mismatch", "stored content is not what the receipt signed")
                continue
        else:
            find("note", "content_unverifiable", f"{entry['by']}: no signed hash covers it")
            continue
        known[digest(entry["in"])], known[digest(entry["out"])] = entry["in"], entry["out"]
    wanted = {h for n in notes for h in (n["in_hash"], n["out_hash"])}
    offered = disclosures.get("contents", [])
    shown = verdict["disclosures"]
    for content in offered if isinstance(offered, list) else []:
        try:
            key = digest(content)
        except Refused:
            key = ""
        if key in wanted:
            known[key] = content
            shown["contents_matched"] += 1
        else:
            shown["contents_unmatched"] += 1
    if isinstance(offered, list) and offered:
        shown["ok"] = shown["contents_unmatched"] == 0 and shown["ok"] is not False
        if shown["contents_unmatched"]:
            find("note", "disclosure_rejected",
                 f"{shown['contents_unmatched']} disclosed content(s) match no signed hash")
    verdict["steps"] = [{"i": n["i"], "signer": n["signer"], "kid": n["kid"],
                         "changed": n["changed"], "in": text_of(known.get(n["in_hash"])),
                         "out": text_of(known.get(n["out_hash"]))} for n in notes]
    verdict["claims"]["said_text"] = text_of(origin["content"])


def _private(origin: Json, keys: _Keys, disclosures: Json, verdict: Json, find: Any) -> None:
    """A holder opens hidden lines to the auditor. The user's signed commitments and
    her signature over the exact text decide; the holder's word does not."""
    offered = disclosures.get("private", [])
    if not isinstance(offered, list) or not offered:
        return
    shown = verdict["disclosures"]

    def reject(code: str, detail: str = "") -> None:
        shown["ok"] = False
        if shown["original_verified"] is None and code.startswith("original"):
            shown["original_verified"] = False
        find("note", "disclosure_rejected", f"{code} {detail}".strip())

    if "privacy" not in origin:
        reject("not_private", "the request has no sealed lines")
        return
    inner = origin["privacy"]["origin"]
    for private in offered:
        try:
            _shape_private(private)
            if private["rid"] != origin["rid"]:
                raise Refused("other_request", private["rid"])
            openings = private["openings"]
            wanted = [o.get("i") if isinstance(o, dict) else None for o in openings]
            if openings:
                privacy._indices(wanted, inner["n"], "openings")  # noqa: SLF001
            lines = privacy._check_openings(inner, openings, wanted)  # noqa: SLF001
            original = private["original"]
            if original is not None:
                privacy._shape(original, privacy.T_ORIGINAL)  # noqa: SLF001
                core.verify_sig(original, keys.creds[origin["kid"]]["pub"], original["kid"])
                if (original["rid"], original["iss"], original["kid"]) != (
                        inner["rid"], inner["iss"], inner["kid"]):
                    raise Refused("original_mismatch", "signed by or for something else")
                if original["commits_hash"] != digest(inner["commits"]):
                    raise Refused("original_mismatch", "not the lines this request commits to")
                whole = len(lines) == inner["n"]
                if whole and (
                        original["text"] != privacy.join_lines([text for _, text in lines])
                        or privacy.split_lines(original["text"]) != [t for _, t in lines]):
                    raise Refused("original_mismatch", "text does not match the opened lines")
        except Refused as error:
            reject("original_mismatch" if error.code in ("bad_signature", "bad_key")
                   else error.code, error.detail)
            continue
        except (KeyError, TypeError, ValueError, AttributeError) as error:
            reject("malformed", type(error).__name__)
            continue
        # ``recipient`` is unsigned metadata written by whoever stored the disclosure.
        # The commitments authenticate the text; nothing authenticates this name, and
        # it is not evidence that the named party decrypted anything.
        shown["lines"].extend([{"i": i, "text": text,
                                "declared_recipient": private["recipient"]}
                               for i, text in lines])
        if original is not None and whole:
            shown["original_verified"], shown["original_text"] = True, original["text"]
        elif original is not None:
            # Her signature is over this text and over the list of commitments, but
            # without every line opened nothing shows the text is those lines.
            shown["original_signed_only"] = original["text"]
            find("note", "original_not_checked_against_lines",
                 "every line must be opened to tie the signed text to the commitments")
        if shown["ok"] is None:
            shown["ok"] = True


def attribute(verdict: Json, added: str) -> Json:
    """Name the first agent whose signed output contains ``added`` while its signed
    input does not. Needs the content of every step up to that agent; a step whose
    content was not stored or disclosed ends the search without a name. A record
    that failed a signature, chain or content check names nobody."""
    if not verdict.get("chain", {}).get("ok") or any(
            f["level"] == INVALID for f in verdict.get("findings", [])):
        return {"agent": None, "matched": 0,
                "reason": "the record did not verify; no signer is named from it"}
    before = verdict.get("claims", {}).get("said_text")
    matched = 0
    for step in verdict.get("steps", []):
        after = step["out"]
        if before is None or after is None:
            return {"agent": None, "matched": matched,
                    "reason": f"content of step {step['i']} is not available"}
        matched += 1
        if added in after and added not in before:
            return {"agent": step["signer"], "matched": matched, "reason": ""}
        before = after
    return {"agent": None, "matched": matched, "reason": "no step added it"}


# ---------------------------------------------------------------- command line

def _load_records(path: Path) -> list[Any]:
    text = path.read_text(encoding="utf-8")
    try:
        whole = json.loads(text)
    except json.JSONDecodeError:
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    return whole if isinstance(whole, list) else [whole]


def main(argv: list[str] | None = None) -> int:
    """``python -m nlip_trail.audit RECORD --anchors A.json --rules R.json``.
    RECORD holds one record, a JSON list of records, or one record per line.
    Prints one verdict per record; exits 0 only if there is at least one record and
    every record is accepted. A file with no record verifies nothing and exits 2."""
    parser = argparse.ArgumentParser(prog="python -m nlip_trail.audit", description=main.__doc__)
    parser.add_argument("record", type=Path)
    parser.add_argument("--anchors", type=Path, required=True)
    parser.add_argument("--rules", type=Path, required=True)
    parser.add_argument("--disclosures", type=Path)
    parser.add_argument("--status-window", type=float, default=STATUS_WINDOW)
    parser.add_argument("--plan", type=int, choices=(1, 2), default=2,
                        help="2 requires login-server status answers (default); 1 does not")
    parser.add_argument("--require-cancellation", action="store_true",
                        help="require the answer that the request was still live")
    parser.add_argument("--require-acceptance", action="store_true",
                        help="require the service's signed acceptance statement")
    parser.add_argument("--added", help="text to attribute to the agent that added it")
    args = parser.parse_args(argv)
    anchors = json.loads(args.anchors.read_text(encoding="utf-8"))
    rules = json.loads(args.rules.read_text(encoding="utf-8"))
    disclosures = (json.loads(args.disclosures.read_text(encoding="utf-8"))
                   if args.disclosures else None)
    records = _load_records(args.record)
    if not records:
        print(f"{args.record}: no record to verify", file=sys.stderr)
        return 2
    accepted = True
    for record in records:
        verdict = verify_record(record, anchors=anchors, rules=rules, disclosures=disclosures,
                                status_window=args.status_window, expected_plan=args.plan,
                                require_cancellation=args.require_cancellation,
                                require_acceptance=args.require_acceptance)
        if args.added is not None:
            verdict["attribution"] = attribute(verdict, args.added)
        accepted = accepted and verdict["accepted"]
        print(json.dumps(verdict, sort_keys=True))
    return 0 if accepted else 1


if __name__ == "__main__":
    sys.exit(main())
