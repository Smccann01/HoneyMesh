#!/usr/bin/env bash
set -euo pipefail
bucket="$1"
archive=/tmp/honeymesh-2.3.6-rc1-Iron-Hive-linux-arm64.tar.gz
expected=0b41349f3ec3073650ebe6afb61917ec697236f5f033b8e35520365295724b2a
wait_health() {
  for _ in $(seq 1 20); do
    if [ "$(curl -ksS -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/api/health 2>/dev/null)" = 200 ]; then
      return 0
    fi
    sleep 1
  done
  return 1
}
mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf
aws s3api get-object --region us-east-1 --bucket "$bucket" \
  --key honeymesh-2.3.6-rc1-Iron-Hive-linux-arm64.tar.gz "$archive" >/dev/null
printf '%s  %s\n' "$expected" "$archive" | sha256sum -c -
mkdir -p /tmp/hm236-lifecycle
tar -xzf "$archive" -C /tmp/hm236-lifecycle
cd /tmp/hm236-lifecycle/honeymesh-2.3.6-rc1-Iron-Hive-linux-arm64
./install.sh
systemctl is-enabled --quiet honeymesh.service
systemctl is-active --quiet honeymesh.service
wait_health
before=$(sha256sum /etc/honeymesh/certs/node/node.crt | cut -d' ' -f1)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
openssl req -new -newkey ed25519 -noenc -subj /CN=honeymesh-node \
  -keyout "$work/node.key" -out "$work/node.csr" >/dev/null 2>&1
cat > "$work/ext" <<'EOF'
subjectAltName=DNS:localhost,IP:127.0.0.1
extendedKeyUsage=serverAuth,clientAuth
EOF
openssl x509 -req -in "$work/node.csr" \
  -CA /etc/honeymesh/certs/ca/ca.crt \
  -CAkey /etc/honeymesh/certs/ca/ca.key \
  -CAcreateserial -days 365 -extfile "$work/ext" \
  -out "$work/node.crt" >/dev/null 2>&1
install -m 0640 -o root -g honeymesh "$work/node.key" /etc/honeymesh/certs/node/node.key
install -m 0640 -o root -g honeymesh "$work/node.crt" /etc/honeymesh/certs/node/node.crt
after=$(sha256sum /etc/honeymesh/certs/node/node.crt | cut -d' ' -f1)
test "$before" != "$after"
systemctl restart honeymesh.service
systemctl is-active --quiet honeymesh.service
wait_health
expected_fp=$(openssl x509 -in /etc/honeymesh/certs/node/node.crt -noout -fingerprint -sha256)
served_fp=$(openssl s_client -connect 127.0.0.1:8443 -servername localhost </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256)
test "$expected_fp" = "$served_fp"
pid=$(systemctl show -P MainPID honeymesh.service)
test "$(awk '/^Uid:/ {print $2}' "/proc/$pid/status")" -ne 0
echo "boot_id=$(cat /proc/sys/kernel/random/boot_id)"
echo "service_pid=$pid"
echo "cert_sha256_before=$before"
echo "cert_sha256_after=$after"
echo 'certificate_rotation=PASS'
