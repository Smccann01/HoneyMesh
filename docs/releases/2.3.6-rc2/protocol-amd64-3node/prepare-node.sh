#!/usr/bin/env bash
set -euo pipefail

bucket="$1"
label="$2"
self_ip="$3"
peer_one="$4"
peer_two="$5"
release_sha="$6"
archive=/tmp/honeymesh-2.3.6-rc2-Iron-Hive-linux-amd64.tar.gz

test "$(uname -m)" = x86_64
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
aws s3api get-object --region us-east-1 --bucket "$bucket" \
  --key honeymesh-2.3.6-rc2-Iron-Hive-linux-amd64.tar.gz "$archive" >/dev/null
printf '%s  %s\n' "$release_sha" "$archive" | sha256sum -c -
mkdir -p /tmp/hm236-federation
tar -xzf "$archive" -C /tmp/hm236-federation
cd /tmp/hm236-federation/honeymesh-2.3.6-rc2-Iron-Hive-linux-amd64
./install.sh
systemctl stop honeymesh.service

aws s3api get-object --region us-east-1 --bucket "$bucket" \
  --key license.json /tmp/honeymesh-test-license.json >/dev/null
install -m 0600 -o honeymesh -g honeymesh \
  /tmp/honeymesh-test-license.json /var/lib/honeymesh/license.json
printf '%s\n' hm236rc2-federation-lab > /var/lib/honeymesh/cluster.id
chown honeymesh:honeymesh /var/lib/honeymesh/cluster.id
chmod 0600 /var/lib/honeymesh/cluster.id

ip netns add hmclient
ip link add hmhost type veth peer name hmpeer
ip link set hmpeer netns hmclient
ip address add 10.77.0.1/24 dev hmhost
ip link set hmhost up
ip netns exec hmclient ip address add 10.77.0.2/24 dev hmpeer
ip netns exec hmclient ip link set lo up
ip netns exec hmclient ip link set hmpeer up

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
openssl req -new -newkey ed25519 -noenc \
  -subj "/CN=honeymesh-$label" \
  -keyout "$work/node.key" -out "$work/node.csr" >/dev/null 2>&1
cat > "$work/ext" <<EOF
subjectAltName=IP:$self_ip,DNS:localhost
extendedKeyUsage=serverAuth,clientAuth
EOF
openssl x509 -req -in "$work/node.csr" \
  -CA /etc/honeymesh/certs/ca/ca.crt \
  -CAkey /etc/honeymesh/certs/ca/ca.key -CAcreateserial \
  -days 2 -extfile "$work/ext" -out "$work/node.crt" >/dev/null 2>&1
install -m 0640 -o root -g honeymesh \
  "$work/node.key" /etc/honeymesh/certs/node/node.key
install -m 0640 -o root -g honeymesh \
  "$work/node.crt" /etc/honeymesh/certs/node/node.crt

export HM_LABEL="$label" HM_SELF_IP="$self_ip" HM_PEER_ONE="$peer_one" HM_PEER_TWO="$peer_two"
python3 - <<'PY'
import json, os
from pathlib import Path
p = Path('/etc/honeymesh/honeymesh.json')
c = json.loads(p.read_text())
c['node_name'] = 'honeymesh-federation-' + os.environ['HM_LABEL']
c['bind_ip'] = os.environ['HM_SELF_IP']
c['interfaces'] = ['hmhost']
c['traps'] = {'2222': {'enabled': True, 'proto': 'tcp', 'banner': 'HoneyMesh test\r\n'}}
c['license_tier'] = 'pro'
c['trusted_network_sharing_enabled'] = True
c['trusted_mesh_network_enabled'] = True
c['mesh']['peers'] = [os.environ['HM_PEER_ONE'] + ':9000', os.environ['HM_PEER_TWO'] + ':9000']
c['mesh']['authoritative_peers'] = c['mesh']['peers']
c['mesh']['tls'] = {
    'cert_file': '/etc/honeymesh/certs/node/node.crt',
    'key_file': '/etc/honeymesh/certs/node/node.key',
    'peer_ca_file': '/etc/honeymesh/certs/mesh-trust.crt',
    'client_ca_file': '/etc/honeymesh/certs/mesh-trust.crt',
}
c['security']['allowlist_base'] = False
c['security']['mesh_data_classification'] = 'L2'
p.write_text(json.dumps(c, indent=2))
PY
chown root:honeymesh /etc/honeymesh/honeymesh.json
chmod 0640 /etc/honeymesh/honeymesh.json
rm -f /var/lib/honeymesh/runtime-state.json
runuser -u honeymesh -- /usr/bin/honeymesh \
  -config /etc/honeymesh/honeymesh.json \
  -state-dir /var/lib/honeymesh -migrate-state

aws s3api put-object --region us-east-1 --bucket "$bucket" \
  --key "certs/$label.crt" --body /etc/honeymesh/certs/ca/ca.crt >/dev/null
echo "node_prepared=$label arch=$(uname -m) self=$self_ip peers=$peer_one,$peer_two"
echo "binary_sha256=$(sha256sum /usr/bin/honeymesh | cut -d' ' -f1)"
echo "ca_cert_sha256=$(sha256sum /etc/honeymesh/certs/ca/ca.crt | cut -d' ' -f1)"
