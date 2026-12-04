"""Absent test evidence must never be classified as an inapplicable attack."""
import importlib.util
import json
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location("plan_table", Path(__file__).resolve().parents[2] / "src/evaluation/run_plan_table.py")
table = importlib.util.module_from_spec(spec)
spec.loader.exec_module(table)


def fixture():
    return {"date": "fixture", "not_posed": {k: "no attack object in this baseline" for k in ("2", "3", "5", "8")},
            "rows": [{"case": k, "attacker": "endpoint", "outcome": "acted on"} for k in ("1", "4", "6", "7", "9", "10")]}


@pytest.mark.parametrize("damage", ["none", "missing_case", "missing_reason"])
def test_missing_evidence_is_an_error(tmp_path, monkeypatch, damage):
    data = fixture()
    if damage == "missing_case":
        data["rows"].pop()
    elif damage == "missing_reason":
        data["not_posed"].pop("2")
    path = tmp_path / "tls.json"
    path.write_text(json.dumps(data))
    monkeypatch.setattr(table, "TLS_RUN", path)
    if damage == "none":
        cells, _ = table.tls_cells()
        assert len(cells) == 10 and cells["2"] == ["cannot be posed"]
    else:
        with pytest.raises(ValueError):
            table.tls_cells()
