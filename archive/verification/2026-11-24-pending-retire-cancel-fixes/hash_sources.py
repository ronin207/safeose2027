"""List and hash every source, test, evaluation and protected file of the third plan by
walking the directories (no shell wildcards). Usage: hash_sources.py OUTPUT_FILE"""
import hashlib, sys
from pathlib import Path
root = Path(__file__).resolve().parents[3]
files = set()
for pattern in ("nlip_trail/lifecycle*.py", "nlip_trail/durable.py", "nlip_trail/lifecycle_app/**/*.py",
                "tests/test_lifecycle*.py", "tests/test_durable.py", "tests/test_conformance_vectors.py",
                "evaluation/run_third_plan.py", "evaluation/export_vectors.py",
                "evaluation/export_message_supplement.py", "conformance/v1/*", "conformance/independent-node/*"):
    found = [p for p in root.glob(pattern) if p.is_file() and "__pycache__" not in p.parts]
    assert found, f"nothing matched {pattern}"
    files.update(found)
lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(root)}" for p in sorted(files)]
Path(sys.argv[1]).write_text("\n".join(lines) + "\n")
print(len(lines), "files")
