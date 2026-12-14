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

tcpdump -Z root -i br-lab -w "$OUT/lab_scan.pcap" -U -q 2>/dev/null &
TCPDUMP=$!
sleep 1
$PY -m netscan 10.20.0.0/24 -i br-lab -o "$OUT"
sleep 1
kill $TCPDUMP; wait $TCPDUMP 2>/dev/null || true
chmod 644 "$OUT/lab_scan.pcap"

$PY tools/check_capture.py "$OUT/lab_scan.pcap" "$OUT/inventory.json"
