#!/usr/bin/env bash
# Virtual OT lab: every device gets its own network namespace and a veth
# cable to one Linux bridge (br-lab, 10.20.0.0/24). The scanner runs on
# the host side of the bridge, so it sees real ARP, real UDP/TCP and real
# Layer-2 PROFINET frames, just without real hardware.
#
#   sudo lab/lab.sh up      start the lab
#   sudo lab/lab.sh down    stop it and remove everything
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
CFG=$ROOT/lab/config
DEV=$ROOT/lab/devices
RUN=/tmp/otlab
PY=${PYTHON:-python3}

# name   ip           mac-suffix
DEVICES="
router 10.20.0.2  02
switch 10.20.0.11 11
plc    10.20.0.21 21
io2    10.20.0.23 23
io3    -          33
meter  10.20.0.31 31
drive  10.20.0.32 32
hmi    10.20.0.40 40
"

start() {  # start <device> <command...>  (runs inside the device's namespace)
  local ns=$1; shift
  N=$((N + 1))
  ip netns exec "ns-$ns" env PYTHONPATH="$ROOT" "$@" >"$RUN/$N-$ns.log" 2>&1 &
  echo $! >>"$RUN/pids"
}

up() {
  mkdir -p "$RUN"; : >"$RUN/pids"; N=0
  ip link add br-lab type bridge
  ip addr add 10.20.0.1/24 dev br-lab
  ip link set br-lab up
  echo "$DEVICES" | while read -r name ipaddr mac; do
    [ -z "$name" ] && continue
    ip netns add "ns-$name"
    ip link add "v-$name" type veth peer name eth0 netns "ns-$name"
    ip link set "v-$name" master br-lab up
    ip netns exec "ns-$name" ip link set eth0 address "02:00:00:20:00:$mac"
    ip netns exec "ns-$name" ip link set eth0 up
    ip netns exec "ns-$name" ip link set lo up
    [ "$ipaddr" != "-" ] && ip netns exec "ns-$name" ip addr add "$ipaddr/24" dev eth0
  done

  # real net-snmp agent (system group only)
  start router snmpd -f -Lo -C -c "$CFG/router_snmpd.conf"
  # managed switch with ENTITY-MIB
  start switch $PY "$DEV/snmp_agent.py" --config "$CFG/switch_snmp.json"
  # PLC: OPC UA + Modbus device ID + PROFINET DCP
  start plc $PY "$DEV/opcua_device.py" --config "$CFG/plc_opcua.json"
  start plc $PY "$DEV/modbus_device.py" --config "$CFG/plc_modbus.json"
  start plc $PY "$DEV/dcp_device.py" --config "$CFG/plc_dcp.json"
  # PROFINET IO devices: one with IP, one without
  start io2 $PY "$DEV/dcp_device.py" --config "$CFG/io2_dcp.json"
  start io3 $PY "$DEV/dcp_device.py" --config "$CFG/io3_dcp.json"
  # energy meter with Modbus device ID, drive without it
  start meter $PY "$DEV/modbus_device.py" --config "$CFG/meter_modbus.json"
  start drive $PY "$DEV/modbus_device.py" --no-fc43
  # HMI: web UI and S7comm port, nothing the scanner can parse yet
  start hmi $PY "$DEV/tcp_listener.py" 80 102

  # wait until the slowest service (OPC UA) listens
  for _ in $(seq 50); do
    ip netns exec ns-plc bash -c '</dev/tcp/127.0.0.1/4840' 2>/dev/null && break
    sleep 0.2
  done
  echo "lab is up: $(wc -l <"$RUN/pids") device processes on br-lab 10.20.0.0/24"
}

down() {
  if [ -f "$RUN/pids" ]; then xargs -r kill 2>/dev/null <"$RUN/pids" || true; fi
  sleep 0.3
  for ns in $(ip netns list | awk '/^ns-/{print $1}'); do
    ip netns pids "$ns" | xargs -r kill -9 2>/dev/null || true
    ip netns del "$ns"
  done
  ip link del br-lab 2>/dev/null || true
  rm -rf "$RUN"
  echo "lab is down"
}

case "${1:-}" in
  up) up ;;
  down) down ;;
  *) echo "usage: $0 up|down"; exit 1 ;;
esac
