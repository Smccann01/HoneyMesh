#!/usr/bin/env python3
"""Check a node's live Pro mesh state and the source of a target ban."""
import json
import ssl
import sys
import time
import urllib.request
from pathlib import Path

SELF_IP, TARGET_IP, EXPECTED_CATEGORY = sys.argv[1:4]
TOKEN = json.loads(Path("/var/lib/honeymesh/runtime-state.json").read_text())["admin_token"]
BASE = f"https://{SELF_IP}:8443"
CONTEXT = ssl._create_unverified_context()


def get(path):
    request = urllib.request.Request(BASE + path, headers={"X-Honey-Token": TOKEN})
    with urllib.request.urlopen(request, context=CONTEXT, timeout=5) as response:
        return json.load(response)


for _ in range(30):
    health = get("/api/health")
    meta = get("/api/bans/meta").get(TARGET_IP)
    if meta is not None:
        break
    time.sleep(1)
else:
    raise SystemExit("target ban did not appear")

result = {
    "target": TARGET_IP,
    "category": meta["category"],
    "reason": meta["reason"],
    "license_tier": health["license_tier"],
    "peer_online": health["peer_online"],
    "blocks_mesh": health["blocks_mesh"],
    "mesh_intel_received": health["mesh_intel_received"],
}
print(json.dumps(result, sort_keys=True))
if result["category"] != EXPECTED_CATEGORY:
    raise SystemExit("unexpected ban category")
if result["license_tier"] != "pro" or result["peer_online"] < 3:
    raise SystemExit("Pro federation is not healthy")
if EXPECTED_CATEGORY == "REMOTE_MESH" and result["mesh_intel_received"] < 1:
    raise SystemExit("mesh intelligence counter did not increase")
