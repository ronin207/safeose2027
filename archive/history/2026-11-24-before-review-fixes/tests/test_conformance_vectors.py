"""Task 3.4: the exported vectors under conformance/v1.

| Check                                                                       | Shows |
| ---                                                                         | --- |
| every stored vector gets the stored verdict from this repository's code     | the files have not drifted from the code |
| a fresh export has the same vector ids and verdicts as the stored files     | the exporter still produces this suite |
| check_static.py, which imports nothing from nlip_trail, agrees on every object and lifecycle vector | those two files and the README are enough without our code |
| every refusal code in the README's verdict lists occurs in the files        | the README does not promise verdicts that are never exercised |

Not shown by any of these: that an implementation written by someone else
reaches the same verdicts. The plan's acceptance condition for 3.4 ("another
implementation can run them without our code") is met only for objects.json and
lifecycle.json, and only by a checker from the same author. messages.json has no
consumer other than our own verifier.
"""

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUITE = ROOT / "conformance" / "v1"
sys.path.insert(0, str(ROOT / "evaluation"))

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
    assert json.loads((tmp_path / "schemas.json").read_text()) == load("schemas.json")


def test_the_checker_without_our_package_agrees() -> None:
    done = subprocess.run([sys.executable, str(SUITE / "check_static.py")],
                          capture_output=True, text=True, cwd=SUITE)
    assert done.returncode == 0, done.stdout + done.stderr
    assert json.loads(done.stdout) == {"checked": 218, "disagreements": []}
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
