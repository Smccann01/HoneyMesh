#!/usr/bin/env bash
set -euo pipefail
self_ip="$1"
target_ip="${2:-10.77.0.3}"
python3 - "$self_ip" "$target_ip" <<'PY'
import json, ssl, sys, urllib.request
from pathlib import Path
token = json.loads(Path('/var/lib/honeymesh/runtime-state.json').read_text())['admin_token']
request = urllib.request.Request(
    'https://' + sys.argv[1] + ':8443/api/ban',
    data=json.dumps({'ip':sys.argv[2], 'reason':'three-node amd64 federation test'}).encode(),
    headers={'X-Honey-Token': token, 'Content-Type': 'application/json'},
    method='POST')
with urllib.request.urlopen(request, context=ssl._create_unverified_context(), timeout=5) as response:
    print('admin_ban_http=' + str(response.status))
    if response.status != 200:
        raise SystemExit(1)
PY
echo "ban_injected_ip=$target_ip"
