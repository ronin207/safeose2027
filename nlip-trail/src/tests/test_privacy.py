"""Selective disclosure primitives (nlip_trail/privacy.py), with no network and no
agents: what each party can open, what a tampering party cannot do, and that no
hidden line is readable in what travels.

Written on 21 November 2026 before these tests were first run:

| Attempt                                                                 | Expected |
| ---                                                                     | --- |
| each recipient opens its own lines; the service opens the exact request | accepted |
| the same request sealed twice                                           | every commitment, salt and box differs |
| a hidden line, its base64 or its plain hash, searched in what travels   | not found |
| a recipient opens another recipient's box                               | refused |
| two recipients' boxes swapped                                           | refused |
| a box from another request to the same recipient put in its place       | refused, by the signed hash and by decryption |
| one byte of a box changed                                               | refused, by the signed hash and by decryption |
| a public line changed, dropped or reordered                             | refused |
| the user's app seals lines that do not match its commitments            | refused by the recipient |
| the user's app signs one full text and seals other lines                | refused by the service |
| an encryption-key statement for another name, another question or late  | refused |
| a policy that names a line that does not exist, or the service twice    | refused before anything is sealed |
"""

import base64
import copy
import hashlib

import pytest

from nlip_trail import privacy
from nlip_trail.core import Key, Refused, b64d, b64e, canon, digest
from nlip_trail.privacy import EncKey, Policy

NOW = 1_800_000_000.0
USER, SERVICE, BROKER, DESK = "alice@orga", "service@orgb", "broker@orga", "gobetween@orgb"
TEXT = ("Order 2 boxes of A4 paper for the Tokyo office.\n"
        "Charge it to cost centre 4471.\r\n"
        "Leave it at door code 9912.\n"
        "Thank you")
PUBLIC = "Order 2 boxes of A4 paper for the Tokyo office.\n"
COST, DOOR = "Charge it to cost centre 4471.\r\n", "Leave it at door code 9912.\n"
POLICY = Policy(public=(0,), service=SERVICE, contexts={BROKER: (1,), DESK: (2, 3)})


class World:
    def __init__(self) -> None:
        self.alice = Key()
        self.enc = {who: EncKey() for who in (SERVICE, BROKER, DESK)}
        self.pubs = {who: key.pub for who, key in self.enc.items()}

    def seal(self, text: str = TEXT, policy: Policy = POLICY, **options) -> privacy.Sealed:
        return privacy.seal_request(self.alice, USER, "assistant", text, policy, self.pubs,
                                    now=NOW, **options)


@pytest.fixture
def w() -> World:
    return World()


def refused(code: str):
    return pytest.raises(Refused, match=f"^{code}")


def resign(w: World, origin: dict, **changes) -> dict:
    """What a dishonest user's app could do: sign a changed origin with her real key."""
    body = {k: v for k, v in origin.items() if k not in ("v", "typ", "sig")}
    body.update(changes)
    return privacy._sign(w.alice, privacy.T_ORIGIN, body)


# ------------------------------------------------------------------ lines

@pytest.mark.parametrize("text", [
    "one line", "one line\n", "a\nb", "a\r\nb\r\n", "\n\nblank lines first\n", " \n",
    "tab\there\n", "not a break: still one line\n", "ends with return\r",
])
def test_lines_join_back_to_the_exact_text(text: str) -> None:
    lines = privacy.split_lines(text)
    assert privacy.join_lines(lines) == text
    assert all(line and "\n" not in line[:-1] for line in lines)


def test_only_a_newline_ends_a_line() -> None:
    assert privacy.split_lines("a b\x0bc\r\nd") == ["a b\x0bc\r\n", "d"]


@pytest.mark.parametrize("text", ["", "x" * (privacy.MAX_TEXT_BYTES + 1),
                                  "\n" * (privacy.MAX_LINES + 1)])
def test_empty_or_oversized_requests_are_refused(text: str) -> None:
    with refused("malformed"):
        privacy.split_lines(text)


# ------------------------------------------------------------------ honest use

def test_each_party_opens_what_the_policy_gives_it_and_nothing_else(w: World) -> None:
    sealed = w.seal()
    bundle = privacy.check_bundle(sealed.bundle, w.alice.pub, now=NOW)
    assert sealed.public_text == PUBLIC == privacy.open_public(bundle)
    assert privacy.open_context(bundle, BROKER, w.enc[BROKER]) == [(1, COST)]
    assert privacy.open_context(bundle, DESK, w.enc[DESK]) == [(2, DOOR), (3, "Thank you")]
    assert privacy.open_context(bundle, "assistant@orga", EncKey()) == []  # given nothing


def test_the_service_gets_the_exact_original_with_the_users_signature(w: World) -> None:
    bundle = privacy.check_bundle(w.seal().bundle, w.alice.pub, now=NOW)
    original = privacy.open_original(bundle, SERVICE, w.enc[SERVICE], w.alice.pub)
    assert original.text == TEXT and original.text.encode() == TEXT.encode()
    assert original.lines == [PUBLIC, COST, DOOR, "Thank you"]
    assert original.signed["typ"] == "p.original" and original.signed["text"] == TEXT


def test_a_request_with_no_private_line_still_seals_the_original(w: World) -> None:
    sealed = w.seal("Order one stapler.", Policy(public=(0,), service=SERVICE))
    bundle = privacy.check_bundle(sealed.bundle, w.alice.pub, now=NOW)
    assert list(bundle["boxes"]) == [SERVICE]
    assert privacy.open_original(bundle, SERVICE, w.enc[SERVICE], w.alice.pub).text \
        == "Order one stapler."


def test_sealing_twice_gives_different_salts_commitments_and_boxes(w: World) -> None:
    a, b = w.seal(rid="same-request-id-0001"), w.seal(rid="same-request-id-0001")
    assert not set(a.origin["commits"]) & set(b.origin["commits"])
    assert a.bundle["public"][0]["salt"] != b.bundle["public"][0]["salt"]
    for who in (SERVICE, BROKER, DESK):
        assert a.bundle["boxes"][who]["epk"] != b.bundle["boxes"][who]["epk"]
        assert a.bundle["boxes"][who]["ct"] != b.bundle["boxes"][who]["ct"]
        assert a.origin["boxes"][who] != b.origin["boxes"][who]


def test_a_commitment_cannot_be_found_by_guessing_a_short_line(w: World) -> None:
    sealed = w.seal("yes\nno\n", Policy(public=(), service=SERVICE, contexts={BROKER: (0,)}))
    rid = sealed.origin["rid"]
    guesses = {privacy.commit(rid, i, bytes(privacy.SALT_BYTES), line)
               for i in (0, 1) for line in ("yes\n", "no\n")}
    guesses |= {b64e(hashlib.sha256(line.encode()).digest()) for line in ("yes\n", "no\n")}
    assert not guesses & set(sealed.origin["commits"])


# ------------------------------------------------------------------ nothing hidden is readable

def spellings(line: str) -> list[bytes]:
    raw = line.encode()
    return [raw, raw.strip(), base64.b64encode(raw), base64.urlsafe_b64encode(raw).rstrip(b"="),
            hashlib.sha256(raw).hexdigest().encode(), b64e(hashlib.sha256(raw).digest()).encode(),
            b"cost centre", b"door code", b"Thank you"]  # each has a space: never in base64


def test_no_hidden_line_is_readable_in_what_travels_or_in_the_manifest(w: World) -> None:
    sealed = w.seal()
    travelling = canon(sealed.bundle) + sealed.public_text.encode()
    recorded = canon(privacy.manifest(sealed.origin)) + canon(sealed.origin)
    for line in (COST, DOOR, "Thank you"):
        for spelling in spellings(line):
            assert spelling not in travelling and spelling not in recorded
    assert PUBLIC.encode().strip() in travelling  # the search itself works


def test_the_manifest_names_only_line_numbers_recipients_and_one_hash(w: World) -> None:
    sealed = w.seal()
    manifest = privacy.manifest(sealed.origin)
    assert manifest == {"rid": sealed.origin["rid"], "origin_hash": digest(sealed.origin),
                        "n": 4, "public": [0], "contexts": {BROKER: [1], DESK: [2, 3]},
                        "service": SERVICE}
    assert not set(sealed.origin["commits"]) & set(str(v) for v in manifest.values())
    other = w.seal(policy=Policy(public=(0, 3), service=SERVICE, contexts={BROKER: (1,)}))
    assert privacy.manifest_hash(other.origin) != privacy.manifest_hash(sealed.origin)


def test_boxes_of_short_and_longer_lines_have_the_same_length(w: World) -> None:
    def length(private: str) -> int:
        sealed = w.seal("task\n" + private, Policy((0,), SERVICE, {BROKER: (1,)}))
        return len(b64d(sealed.bundle["boxes"][BROKER]["ct"]))
    assert length("no") == length("yes, by Friday") and length("no") % privacy.PAD_BLOCK == 16


# ------------------------------------------------------------------ a dishonest party on the path

def test_a_recipient_cannot_open_another_recipients_box(w: World) -> None:
    bundle = w.seal().bundle
    with refused("stale_enc_key"):   # its own key is not the one the box names
        privacy.open_context(bundle, BROKER, w.enc[DESK])
    origin = bundle["origin"]
    for kind, who in ((privacy.KIND_CONTEXT, DESK), (privacy.KIND_ORIGINAL, SERVICE)):
        context = privacy._context(origin["rid"], USER, who, kind)
        box = dict(bundle["boxes"][who], ekid=w.enc[BROKER].ekid)  # pretend it is for my key
        with refused("bad_box"):
            privacy._open_box(box, context, w.enc[BROKER])


def test_swapped_boxes_are_refused(w: World) -> None:
    bundle = copy.deepcopy(w.seal().bundle)
    bundle["boxes"][BROKER], bundle["boxes"][DESK] = bundle["boxes"][DESK], bundle["boxes"][BROKER]
    with refused("box_mismatch"):
        privacy.check_bundle(bundle, w.alice.pub, now=NOW)


def test_a_box_from_another_request_is_refused_twice_over(w: World) -> None:
    first, second = w.seal(), w.seal()
    bundle = copy.deepcopy(second.bundle)
    bundle["boxes"][BROKER] = first.bundle["boxes"][BROKER]
    with refused("box_mismatch"):                       # not the box she signed
        privacy.check_bundle(bundle, w.alice.pub, now=NOW)
    context = privacy._context(second.origin["rid"], USER, BROKER, privacy.KIND_CONTEXT)
    with refused("bad_box"):                            # and it does not decrypt here
        privacy._open_box(first.bundle["boxes"][BROKER], context, w.enc[BROKER])


@pytest.mark.parametrize("part", ["ct", "nonce", "epk"])
def test_a_changed_box_is_refused_twice_over(w: World, part: str) -> None:
    sealed = w.seal()
    bundle = copy.deepcopy(sealed.bundle)
    raw = bytearray(b64d(bundle["boxes"][SERVICE][part]))
    raw[-1] ^= 1
    bundle["boxes"][SERVICE][part] = b64e(bytes(raw))
    with refused("box_mismatch"):
        privacy.check_bundle(bundle, w.alice.pub, now=NOW)
    context = privacy._context(sealed.origin["rid"], USER, SERVICE, privacy.KIND_ORIGINAL)
    with refused("bad_box"):
        privacy._open_box(bundle["boxes"][SERVICE], context, w.enc[SERVICE])


@pytest.mark.parametrize("change", ["missing", "extra", "wrong_name", "wrong_kind"])
def test_a_missing_extra_or_relabelled_box_is_refused(w: World, change: str) -> None:
    bundle = copy.deepcopy(w.seal().bundle)
    if change == "missing":
        del bundle["boxes"][DESK]
    elif change == "extra":
        bundle["boxes"]["mallory@orgb"] = bundle["boxes"][DESK]
    elif change == "wrong_name":
        bundle["boxes"][DESK]["to"] = BROKER
    else:
        bundle["boxes"][DESK]["kind"] = privacy.KIND_ORIGINAL
    with pytest.raises(Refused, match="^box_(missing|mismatch)"):
        privacy.check_bundle(bundle, w.alice.pub, now=NOW)


@pytest.mark.parametrize("change", ["text", "salt", "dropped", "extra", "index"])
def test_a_changed_public_line_is_refused(w: World, change: str) -> None:
    sealed = w.seal(policy=Policy(public=(0, 3), service=SERVICE, contexts={BROKER: (1,)}))
    bundle = copy.deepcopy(sealed.bundle)
    if change == "text":
        bundle["public"][0]["text"] = "Order 200 boxes of A4 paper for the Tokyo office.\n"
    elif change == "salt":
        bundle["public"][0]["salt"] = b64e(bytes(privacy.SALT_BYTES))
    elif change == "dropped":
        bundle["public"].pop()
    elif change == "extra":
        bundle["public"].append(bundle["public"][0])
    else:
        bundle["public"][1]["i"] = 2
    with refused("opening_mismatch"):
        privacy.check_bundle(bundle, w.alice.pub, now=NOW)


def test_a_public_line_that_is_not_valid_text_is_refused_not_a_crash(w: World) -> None:
    bundle = copy.deepcopy(w.seal().bundle)
    bundle["public"][0]["text"] = "Order \ud800 boxes\n"   # a lone surrogate, legal in JSON
    with refused("malformed"):
        privacy.check_bundle(bundle, w.alice.pub, now=NOW)
    with refused("malformed"):
        privacy.split_lines("Order \ud800 boxes\n")


@pytest.mark.parametrize("field,value", [
    ("public", [0, 1]), ("service", BROKER), ("aud", "mallory"), ("n", 3),
    ("contexts", {BROKER: [1, 2], DESK: [2, 3]}),
])
def test_a_changed_origin_is_refused(w: World, field: str, value) -> None:
    bundle = copy.deepcopy(w.seal().bundle)
    bundle["origin"][field] = value
    with pytest.raises(Refused):
        privacy.check_bundle(bundle, w.alice.pub, now=NOW)
    with refused("bad_signature"):
        privacy.check_origin(dict(w.seal().origin, aud="mallory"), w.alice.pub, now=NOW)


def test_an_origin_signed_by_someone_else_is_refused(w: World) -> None:
    bundle = w.seal().bundle
    with pytest.raises(Refused, match="^(bad_key|bad_signature)"):
        privacy.check_bundle(bundle, Key().pub, now=NOW)


@pytest.mark.parametrize("now", [NOW - 61, NOW + 300, NOW + 10_000])
def test_a_request_outside_its_time_window_is_refused(w: World, now: float) -> None:
    with refused("expired"):
        privacy.check_bundle(w.seal().bundle, w.alice.pub, now=now)


# ------------------------------------------------------------------ a dishonest user's app

def test_lines_that_do_not_match_the_commitments_are_refused_by_the_recipient(w: World) -> None:
    sealed = w.seal()
    commits = list(sealed.origin["commits"])
    commits[1] = privacy.commit(sealed.origin["rid"], 1, bytes(privacy.SALT_BYTES), "other\n")
    bundle = dict(sealed.bundle, origin=resign(w, sealed.origin, commits=commits))
    privacy.check_bundle(bundle, w.alice.pub, now=NOW)       # nothing public is wrong
    with refused("opening_mismatch"):
        privacy.open_context(bundle, BROKER, w.enc[BROKER])
    with refused("opening_mismatch"):
        privacy.open_original(bundle, SERVICE, w.enc[SERVICE], w.alice.pub)
    assert privacy.open_context(bundle, DESK, w.enc[DESK]) == [(2, DOOR), (3, "Thank you")]


def test_a_full_text_that_differs_from_the_sealed_lines_is_refused_by_the_service(w: World) -> None:
    sealed = w.seal()
    origin = sealed.origin
    rid, lines = origin["rid"], privacy.split_lines(TEXT)
    salts = [bytes([i + 1]) * privacy.SALT_BYTES for i in range(len(lines))]
    commits = [privacy.commit(rid, i, salts[i], lines[i]) for i in range(len(lines))]
    forged = privacy._sign(w.alice, privacy.T_ORIGINAL, {
        "rid": rid, "iss": USER, "kid": w.alice.kid,
        "text": TEXT.replace("2 boxes", "200 boxes"), "commits_hash": digest(commits),
        "iat": NOW})
    box = privacy._seal_box(
        privacy._context(rid, USER, SERVICE, privacy.KIND_ORIGINAL), w.pubs[SERVICE], {
            "rid": rid, "to": SERVICE, "kind": privacy.KIND_ORIGINAL, "original": forged,
            "openings": [{"i": i, "salt": b64e(salts[i]), "text": lines[i]}
                         for i in range(len(lines))]})
    boxes = dict(sealed.bundle["boxes"], **{SERVICE: box})
    new_origin = resign(w, origin, commits=commits,
                        boxes=dict(origin["boxes"], **{SERVICE: digest(box)}),
                        enc=dict(origin["enc"], **{SERVICE: box["ekid"]}))
    bundle = {"origin": new_origin, "boxes": boxes,
              "public": [{"i": 0, "salt": b64e(salts[0]), "text": lines[0]}]}
    privacy.check_bundle(bundle, w.alice.pub, now=NOW)
    with refused("original_mismatch"):
        privacy.open_original(bundle, SERVICE, w.enc[SERVICE], w.alice.pub)


def test_only_the_named_service_can_ask_for_the_original(w: World) -> None:
    bundle = w.seal().bundle
    with refused("not_recipient"):
        privacy.open_original(bundle, BROKER, w.enc[BROKER], w.alice.pub)
    with refused("stale_enc_key"):
        privacy.open_original(bundle, SERVICE, EncKey(), w.alice.pub)


# ------------------------------------------------------------------ encryption keys

NONCE = "a-fresh-question-0001"


def test_an_encryption_key_statement_answers_one_fresh_question(w: World) -> None:
    signer, enc = Key(), EncKey()
    binding = enc.binding(signer, SERVICE, NONCE, now=NOW)
    assert privacy.check_enc_binding(binding, signer.pub, expect_id=SERVICE, nonce=NONCE,
                                     now=NOW + 5) == enc.pub


@pytest.mark.parametrize("case,code", [
    ("other_name", "wrong_identity"), ("other_question", "stale_enc_key"),
    ("late", "stale_enc_key"), ("early", "stale_enc_key"), ("other_signer", "bad_"),
    ("key_changed", "bad_signature"), ("extra_field", "malformed"),
])
def test_a_wrong_encryption_key_statement_is_refused(case: str, code: str) -> None:
    signer, enc = Key(), EncKey()
    binding = enc.binding(signer, SERVICE, NONCE, now=NOW)
    expect, nonce, now, pub = SERVICE, NONCE, NOW, signer.pub
    if case == "other_name":
        expect = BROKER
    elif case == "other_question":
        nonce = "another-question-0002"
    elif case == "late":
        now = NOW + 61
    elif case == "early":
        now = NOW - 61
    elif case == "other_signer":
        pub = Key().pub
    elif case == "key_changed":
        binding = dict(binding, enc=EncKey().pub)
    else:
        binding = dict(binding, admin=True)
    with refused(code):
        privacy.check_enc_binding(binding, pub, expect_id=expect, nonce=nonce, now=now)


def test_a_weak_or_malformed_encryption_key_is_not_sealed_to(w: World) -> None:
    for bad in (b64e(bytes(32)), b64e(bytes(31)), b64e(b"\x01" + bytes(31))):
        with refused("bad_enc_key"):
            privacy.seal_request(w.alice, USER, "assistant", TEXT, POLICY,
                                 dict(w.pubs, **{BROKER: bad}), now=NOW)


def test_a_recipient_with_no_key_stops_the_request(w: World) -> None:
    pubs = {who: pub for who, pub in w.pubs.items() if who != DESK}
    with refused("no_enc_key"):
        privacy.seal_request(w.alice, USER, "assistant", TEXT, POLICY, pubs, now=NOW)


def test_an_encryption_key_survives_being_saved_and_loaded() -> None:
    key = EncKey()
    assert EncKey.from_bytes(key.to_bytes()).pub == key.pub


# ------------------------------------------------------------------ policy

@pytest.mark.parametrize("policy", [
    Policy(public=(4,), service=SERVICE),                       # no such line
    Policy(public=(1, 0), service=SERVICE),                     # not in order
    Policy(public=(0, 0), service=SERVICE),                     # twice
    Policy(public=(0,), service=SERVICE, contexts={SERVICE: (1,)}),
    Policy(public=(0,), service=SERVICE, contexts={BROKER: ()}),
    Policy(public=(0,), service=SERVICE, contexts={"broker": (1,)}),
    Policy(public=(0,), service="service"),
    Policy(public=(True,), service=SERVICE),
])
def test_a_wrong_policy_is_refused_before_anything_is_sealed(w: World, policy: Policy) -> None:
    with refused("policy_invalid"):
        w.seal(policy=policy)


def test_a_policy_is_read_from_configuration() -> None:
    config = {"public": [0], "service": SERVICE, "contexts": {BROKER: [1]}}
    assert Policy.from_config(config) == Policy((0,), SERVICE, {BROKER: (1,)})
    for bad in ({"public": [0]}, {"public": 0, "service": SERVICE},
                {"public": [0], "service": SERVICE, "model_decides": True}):
        with refused("policy_invalid"):
            Policy.from_config(bad)
