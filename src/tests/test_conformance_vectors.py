"""Task 3.4: the exported vectors under src/conformance/v1.

| Check                                                                       | Shows |
| ---                                                                         | --- |
| every stored vector gets the stored verdict from this repository's code     | the files have not drifted from the code |
| a fresh export has the same vector ids and verdicts as the stored files     | the exporter still produces this suite |
| check_static.py, which imports nothing from nlip_trail, agrees on every object and lifecycle vector | those two files and the README are enough without our code |
| every refusal code in the README's verdict lists occurs in the files        | the README does not promise verdicts that are never exercised |

| the supplement file added on 24 November gets its stored verdicts and re-exports to the same ids and verdicts | the added file has not drifted either |
| the four files the second checker read still have the hashes it recorded    | no vector was regenerated after its run |

State on 24 November 2026: the independent JavaScript checker reproduced
objects.json and lifecycle.json (218 of 218) and could not implement messages.json
from the README. The README now states the message rules; check_static.py, by
the same author as the implementation, follows them and agrees on all 130 message
vectors. Whether an implementation by someone else does is not shown by anything here.
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SUITE = ROOT / "src/conformance" / "v1"
sys.path.insert(0, str(ROOT / "src/evaluation"))

import export_vectors as export  # noqa: E402


def load(name: str) -> dict:
    return json.loads((SUITE / name).read_text())


def test_stored_vectors_get_their_stored_verdicts_from_our_code() -> None:
    for vector in load("objects.json")["vectors"]:
        assert export.object_verdict(vector["object"], vector["typ"], vector["public_key"],
                                     vector["kid"]) == vector["expect"], vector["id"]
    for vector in load("lifecycle.json")["vectors"]:
        assert export.lifecycle_verdict(vector["request"], vector["typ"],
                                        vector["current_credential"]) == vector["expect"], \
            vector["id"]
    messages = load("messages.json")
    for vector in messages["vectors"]:
        assert export.message_verdict(vector["message"], messages["login_server_keys"],
                                      messages["receiver"],
                                      vector.get("now", messages["now"])) == vector["expect"], \
            vector["id"]


def test_a_fresh_export_matches_the_stored_suite(tmp_path: Path) -> None:
    export.write(tmp_path)
    for name in ("objects.json", "lifecycle.json", "messages.json"):
        stored = {v["id"]: v["expect"] for v in load(name)["vectors"]}
        fresh = {v["id"]: v["expect"]
                 for v in json.loads((tmp_path / name).read_text())["vectors"]}
        # Credential vectors are named after their subject; keys differ between exports.
        assert stored == fresh, name
    # The stored schemas.json is the file the second checker hashed and is left as it was;
    # the "credential" request added afterwards is described in the README (S21).
    fresh_schemas = json.loads((tmp_path / "schemas.json").read_text())
    assert fresh_schemas["schemas"].pop("credential") == {
        "identity": ["string"], "kid": ["string"], "jti": ["string"],
        "iat": ["integer", "number"]}
    assert fresh_schemas == load("schemas.json")


def test_the_checker_without_our_package_agrees() -> None:
    done = subprocess.run([sys.executable, str(SUITE / "check_static.py")],
                          capture_output=True, text=True, cwd=SUITE)
    assert done.returncode == 0, done.stdout + done.stderr
    assert json.loads(done.stdout) == {"checked": 348, "disagreements": []}
    source = (SUITE / "check_static.py").read_text()
    assert "import nlip_trail" not in source and "from nlip_trail" not in source


def test_the_suite_exercises_every_verdict_it_names() -> None:
    assert {v["expect"] for v in load("objects.json")["vectors"]} == {
        "valid", "malformed", "bad_key", "bad_signature"}
    assert {v["expect"] for v in load("lifecycle.json")["vectors"]} == {
        "valid", "malformed", "bad_key", "bad_signature", "no_credential", "key_reused"}
    verdicts = {v["expect"] for v in load("messages.json")["vectors"]}
    assert {"accepted", "trail_altered", "message_altered", "bad_signature", "stale",
            "no_envelope"} <= verdicts
    accepted = [v for v in load("messages.json")["vectors"] if v["expect"] == "accepted"]
    assert [v["id"] for v in accepted if "note" not in v] == ["message/honest",
                                                              "message/at-window-end"]


def test_the_supplement_gets_its_stored_verdicts_and_re_exports_the_same(tmp_path: Path) -> None:
    import export_message_supplement as supplement

    stored = load("messages-signed-by-sender.json")
    for vector in stored["vectors"]:
        assert export.message_verdict(vector["message"], stored["login_server_keys"],
                                      stored["receiver"],
                                      vector.get("now", stored["now"])) == vector["expect"], \
            vector["id"]
    assert supplement.write(tmp_path) == {v["id"]: v["expect"] for v in stored["vectors"]}
    reached = {v["expect"] for v in stored["vectors"]}
    assert {"broken_link", "content_mismatch", "wrong_audience", "wrong_reply", "no_origin",
            "duplicate_envelope"} <= reached


def test_the_files_the_second_checker_read_were_not_regenerated() -> None:
    import hashlib

    recorded = json.loads((ROOT / "archive" / "verification" / "2026-11-24-codex-third-plan"
                           / "conformance-first.json").read_text())["inputs"]
    for name in ("schemas.json", "objects.json", "lifecycle.json", "messages.json"):
        assert hashlib.sha256((SUITE / name).read_bytes()).hexdigest() == recorded[name], name
