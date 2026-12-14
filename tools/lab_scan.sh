#!/usr/bin/env bash
# Start the lab, record a full scan with tcpdump, check it with tshark, stop the lab.
# Needs root. Output goes to ${1:-out/}.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${1:-out}
PY=${PYTHON:-python3}
mkdir -p "$OUT"

lab/lab.sh up
trap 'kill $TCPDUMP 2>/dev/null || true; lab/lab.sh down' EXIT
sleep 1

CAP=/tmp/otlab_scan.pcap   # tcpdump is AppArmor-confined on Ubuntu; /tmp is always allowed
rm -f "$CAP"
tcpdump -Z root -i br-lab -w "$CAP" -U -q 2>/dev/null &
TCPDUMP=$!
sleep 1
$PY -m netscan 10.20.0.0/24 -i br-lab -o "$OUT"
sleep 1
kill $TCPDUMP; wait $TCPDUMP 2>/dev/null || true
ls -la "$CAP"
cp "$CAP" "$OUT/lab_scan.pcap"
chmod -R a+rX "$OUT"
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER" "$OUT"

ls -la "$OUT"; id "${SUDO_USER:-root}"; tshark --version | head -1
# check as the normal user if there is one; tshark doesn't need root to read a file
if [ -n "${SUDO_USER:-}" ]; then
  sudo -u "$SUDO_USER" env PATH="$PATH" "$PY" tools/check_capture.py "$OUT/lab_scan.pcap" "$OUT/inventory.json"
else
  $PY tools/check_capture.py "$OUT/lab_scan.pcap" "$OUT/inventory.json"
fi
