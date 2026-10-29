#!/usr/bin/env bash
set -euo pipefail

bucket="$1"
archive=/tmp/honeymesh-2.3.6-rc1-Iron-Hive-linux-arm64.tar.gz
expected=0b41349f3ec3073650ebe6afb61917ec697236f5f033b8e35520365295724b2a

cleanup() {
  systemctl stop honeymesh.service 2>/dev/null || true
  ip netns delete hmclient 2>/dev/null || true
  ip link delete hmhost 2>/dev/null || true
}
trap cleanup EXIT

test "$(uname -m)" = aarch64
echo "architecture=$(uname -m) kernel=$(uname -r)"
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
aws s3api get-object --region us-east-1 --bucket "$bucket" \
  --key honeymesh-2.3.6-rc1-Iron-Hive-linux-arm64.tar.gz "$archive" >/dev/null
printf '%s  %s\n' "$expected" "$archive" | sha256sum -c -
mkdir -p /tmp/hm236
tar -xzf "$archive" -C /tmp/hm236
cd /tmp/hm236/honeymesh-2.3.6-rc1-Iron-Hive-linux-arm64
./install.sh
test -x /usr/bin/honeymesh

ip netns add hmclient
ip link add hmhost type veth peer name hmpeer
ip link set hmpeer netns hmclient
ip address add 10.77.0.1/24 dev hmhost
ip link set hmhost up
ip netns exec hmclient ip address add 10.77.0.2/24 dev hmpeer
ip netns exec hmclient ip link set lo up
ip netns exec hmclient ip link set hmpeer up

python3 - <<'PY'
import json
from pathlib import Path
p = Path('/etc/honeymesh/honeymesh.json')
c = json.loads(p.read_text())
c['interfaces'] = ['hmhost']
c['node_name'] = 'honeymesh-arm64-operator-test'
c['traps'] = {'2222': {'enabled': True, 'proto': 'tcp', 'banner': 'HoneyMesh ARM64 test\r\n'}}
c['security']['allowlist_base'] = False
c['security']['trap_ban_hits'] = 2
p.write_text(json.dumps(c, indent=2))
p.chmod(0o640)
PY
chown root:honeymesh /etc/honeymesh/honeymesh.json
systemctl restart honeymesh.service
sleep 4
systemctl is-active --quiet honeymesh.service
pid=$(systemctl show -P MainPID honeymesh.service)
echo "service_pid=$pid"
awk '/^(Uid|Gid|Groups|CapEff|CapBnd|NoNewPrivs):/ {print}' "/proc/$pid/status"
test "$(awk '/^Uid:/ {print $2}' "/proc/$pid/status")" -ne 0
stat -c '%U:%G %a %n' /etc/honeymesh/honeymesh.json /etc/honeymesh/certs/node/node.key /var/lib/honeymesh/runtime-state.json
curl -ksS -o /tmp/hm236-health.json -w 'health_http=%{http_code}\n' https://127.0.0.1:8443/api/health
test "$(curl -ksS -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/api/health)" = 200
ip -details link show hmhost | grep 'prog/xdp'

api() {
  action="$1" payload="$2" python3 - <<'PY'
import json, os, ssl, urllib.request
from pathlib import Path
state = json.loads(Path('/var/lib/honeymesh/runtime-state.json').read_text())
request = urllib.request.Request(
    'https://127.0.0.1:8443/api/' + os.environ['action'],
    data=os.environ['payload'].encode(),
    headers={'X-Honey-Token': state['admin_token'], 'Content-Type': 'application/json'},
    method='POST')
with urllib.request.urlopen(request, context=ssl._create_unverified_context(), timeout=5) as response:
    print('api_' + os.environ['action'] + '=' + str(response.status))
PY
}

api iface '{"name":"hmhost","enable":false}'
if ip -details link show hmhost | grep -q 'prog/xdp'; then exit 1; fi
api iface '{"name":"hmhost","enable":true}'
ip -details link show hmhost | grep 'prog/xdp'
api mode '{"mode":"ENFORCE"}'

probe() {
  if timeout 2 ip netns exec hmclient bash -c 'echo >/dev/tcp/10.77.0.1/2222' 2>/dev/null; then
    echo connected
  else
    code=$?
    if [ "$code" -eq 124 ]; then echo timeout; else echo "error:$code"; fi
  fi
}

first=$(probe); sleep 1
second=$(probe); sleep 1
third=$(probe)
echo "probes=$first,$second,$third"
test "$first" = connected
test "$second" = connected
test "$third" = timeout
api allow '{"ip":"10.77.0.2","reason":"native ARM64 test unban"}'
after=$(probe)
echo "after_unban=$after"
test "$after" = connected
systemctl restart honeymesh.service
sleep 4
systemctl is-active --quiet honeymesh.service
test "$(curl -ksS -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/api/health)" = 200
ip -details link show hmhost | grep 'prog/xdp'
systemctl stop honeymesh.service
if ip -details link show hmhost | grep -q 'prog/xdp'; then echo 'XDP remained attached after stop' >&2; exit 1; fi
echo 'native_arm64_service_test=PASS'
