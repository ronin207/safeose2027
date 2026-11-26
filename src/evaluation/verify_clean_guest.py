"""Before setup: verify the fresh Linux guest and source-only transfer."""
import hashlib
import json
from pathlib import Path
import shutil
import sys

for name in (".venv", "src/vendor", ".tools"):
    assert not Path(name).exists(), f"Pre-existing {name}"
assert shutil.which("uv") is None, "Pre-existing uv"
mounts = [line.split() for line in Path("/proc/mounts").read_text().splitlines()]
shared = [row for row in mounts if row[2] in ("virtiofs", "9p", "fuse.sshfs", "vboxsf", "fuse.vmhgfs-fuse")]
print("Host filesystem mounts:", shared)
assert not shared, "Host filesystem mount detected"
manifest = json.loads(Path(sys.argv[1]).read_text())
changed = [p for p, expected in manifest.items()
           if hashlib.sha256(Path(p).read_bytes()).hexdigest() != expected]
assert not changed, f"Source mismatches: {changed}"
print(f"All {len(manifest)} source hashes match; no pre-existing project environment, vendor checkout or uv")
