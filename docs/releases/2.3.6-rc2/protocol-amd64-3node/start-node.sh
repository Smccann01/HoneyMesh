#!/usr/bin/env bash
set -euo pipefail
bucket="$1"
label="$2"
self_ip="$3"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for peer in a b c; do
  aws s3api get-object --region us-east-1 --bucket "$bucket" \
    --key "certs/$peer.crt" "$work/$peer.crt" >/dev/null
done
cat "$work/a.crt" "$work/b.crt" "$work/c.crt" > "$work/mesh-trust.crt"
install -m 0640 -o root -g honeymesh \
  "$work/mesh-trust.crt" /etc/honeymesh/certs/mesh-trust.crt

systemctl start honeymesh.service
for _ in $(seq 1 25); do
  if curl -ksSf "https://$self_ip:8443/api/health" -o "$work/health.json"; then
    break
  fi
  sleep 1
done
systemctl is-active --quiet honeymesh.service
python3 - "$work/health.json" <<'PY'
import json, sys
h = json.load(open(sys.argv[1]))
print('health_status=' + str(h.get('status')))
print('license_tier=' + str(h.get('license_tier')))
print('premium_enabled=' + str(h.get('premium_enabled')))
print('trusted_mesh_network_enabled=' + str(h.get('trusted_mesh_network_enabled')))
if h.get('status') != 'ok' or h.get('license_tier') != 'pro' or not h.get('trusted_mesh_network_enabled'):
    raise SystemExit('premium mesh did not start')
PY
pid=$(systemctl show -P MainPID honeymesh.service)
awk '/^(Uid|Gid|CapEff|CapBnd|NoNewPrivs):/ {print}' "/proc/$pid/status"
ip -details link show hmhost | grep 'prog/xdp'
echo "node_started=$label pid=$pid trust_bundle_sha256=$(sha256sum /etc/honeymesh/certs/mesh-trust.crt | cut -d' ' -f1)"
