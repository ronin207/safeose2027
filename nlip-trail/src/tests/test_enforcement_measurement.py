"""A lifecycle measurement must not count an outage or a late reply refusal."""
import importlib.util
from pathlib import Path
import sys

import pytest
import httpx

directory = Path(__file__).resolve().parents[2] / "src/evaluation"
sys.path.insert(0, str(directory))
spec = importlib.util.spec_from_file_location("run_enforcement", directory / "run_enforcement.py")
measurement = importlib.util.module_from_spec(spec)
spec.loader.exec_module(measurement)


@pytest.mark.parametrize("error,actions,expected", [
    ("credential_revoked", 0, True),
    ("credential_revoked", 1, False),
    ("ConnectError: timed out", 0, False),
    (None, 0, False),
])
def test_only_expected_refusal_before_action_counts(error, actions, expected):
    row = {"error": error, "actions_added": actions}
    assert measurement.refused_before_action(row, "credential_revoked") is expected


def test_http_refusal_reason_comes_from_response_body():
    request = httpx.Request("POST", "https://localhost/nlip")
    response = httpx.Response(403, request=request, text="service refused: request_cancelled")
    try:
        response.raise_for_status()
    except httpx.HTTPStatusError as error:
        assert "request_cancelled" not in str(error)
        assert "service refused: request_cancelled" in measurement.failure_detail(error)
