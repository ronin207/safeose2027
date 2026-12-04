"""The reproduction command must not turn failed checks into successful reports."""
import os
from pathlib import Path
import shutil
import subprocess

import pytest


@pytest.mark.parametrize("mode", ["success", "setup_failure", "run_failure", "different_rows"])
def test_reproduction_exit_status(tmp_path, mode):
    source = Path(__file__).resolve().parents[2]
    project = tmp_path / "source"
    (project / "src/evaluation").mkdir(parents=True)
    (project / "results").mkdir()
    for name in ("fresh_check.sh", "compare_results.py"):
        shutil.copy2(source / "src/evaluation" / name, project / "src/evaluation" / name)
    setup = project / "setup.sh"
    setup.write_text('#!/bin/sh\n[ "$CHECK_MODE" != setup_failure ] || exit 7\nmkdir -p .venv/bin\ncp "$TEST_RUNNER" .venv/bin/python\necho "fixture setup passed"\n')
    setup.chmod(0o755)
    for name in ("scripted", "plan_cases", "second_plan", "timings", "bearer_tls", "guidelines", "reply_cases", "baseline_tls", "tls_only"):
        (project / "results" / (name + ".md")).write_text("| outcome | refused |\n")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    uv = bindir / "uv"
    uv.write_text('''#!/bin/sh
if [ "$1" = src/evaluation/run_scripted.py ]; then
  [ "$CHECK_MODE" != run_failure ] || exit 8
  if [ "$CHECK_MODE" = different_rows ]; then
    printf '| outcome | missed |\n' > results/scripted.md
  fi
fi
exit 0
''')
    uv.chmod(0o755)
    run = subprocess.run(
        ["bash", str(project / "src/evaluation/fresh_check.sh"), str(tmp_path / "copy")],
        env={**os.environ, "PATH": str(bindir) + os.pathsep + os.environ["PATH"], "CHECK_MODE": mode,
             "TEST_RUNNER": str(uv)},
        capture_output=True, text=True,
    )
    assert (run.returncode == 0) == (mode == "success"), run.stdout + run.stderr
    report = project / "results/fresh_check.md"
    assert ("Outcome: PASS" in report.read_text()) == (mode == "success")
    if mode != "success":
        assert "Outcome: FAIL" in report.read_text()
