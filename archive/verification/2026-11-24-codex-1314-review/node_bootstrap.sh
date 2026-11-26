#!/bin/sh
set -eu
cd /tmp
NODE_FILE=node-v22.14.0-linux-arm64.tar.xz
curl --proto '=https' --tlsv1.2 -fLO "https://nodejs.org/dist/v22.14.0/$NODE_FILE"
curl --proto '=https' --tlsv1.2 -fLo node-SHASUMS256.txt https://nodejs.org/dist/v22.14.0/SHASUMS256.txt
python3 - <<'PY'
from pathlib import Path
rows=[r for r in Path('node-SHASUMS256.txt').read_text().splitlines() if r.split()[-1]=='node-v22.14.0-linux-arm64.tar.xz']
assert len(rows)==1
Path('node-selected.sha256').write_text(rows[0]+'\n')
PY
sha256sum -c node-selected.sha256
tar -xJf "$NODE_FILE"
sudo ln -s /tmp/node-v22.14.0-linux-arm64/bin/node /usr/local/bin/node
node --version
