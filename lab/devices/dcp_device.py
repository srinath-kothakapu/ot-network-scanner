"""Simulated PROFINET device: answers DCP Identify (All or by NameOfStation).

Only the identify part of DCP; no Set, no cyclic IO. Runs on a raw socket,
so it needs root (inside its network namespace in the lab).
"""
import argparse
import json
import os
import random
import select
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from netscan import dcp  # noqa: E402
from netscan.rawsock import if_mac, open_raw  # noqa: E402

ROLE_BITS = {"IO-Device": 0x01, "IO-Controller": 0x02}


def blocks_for(cfg, mac: bytes):
    ip = socket.inet_aton(cfg.get("ip", "0.0.0.0"))
    mask = socket.inet_aton(cfg.get("netmask", "0.0.0.0"))
    gw = socket.inet_aton(cfg.get("gateway", "0.0.0.0"))
    ip_info = 0x0001 if cfg.get("ip", "0.0.0.0") != "0.0.0.0" else 0x0000
    return [
        dcp.build_block(dcp.OPT_DEVPROP, dcp.SUB_VENDOR, cfg["typeOfStation"].encode()),
        dcp.build_block(dcp.OPT_DEVPROP, dcp.SUB_NAME, cfg["nameOfStation"].encode()),
        dcp.build_block(dcp.OPT_DEVPROP, dcp.SUB_DEVICE_ID,
                        struct.pack(">HH", int(cfg["vendorId"], 16), int(cfg["deviceId"], 16))),
        dcp.build_block(dcp.OPT_DEVPROP, dcp.SUB_ROLE, bytes([ROLE_BITS[cfg["role"]], 0])),
        dcp.build_block(dcp.OPT_DEVPROP, dcp.SUB_INSTANCE, bytes([0, 1])),
        dcp.build_block(dcp.OPT_IP, dcp.SUB_IP_PARAM, ip + mask + gw, block_info=ip_info),
    ]


def is_identify_for_me(frame: bytes, name: str):
    """Return xid if this is an Identify request we must answer, else None."""
    if len(frame) < 30 or frame[12:14] != b"\x88\x92":
        return None
    frame_id, service, stype, xid, _delay, dlen = struct.unpack(">HBBIHH", frame[14:26])
    if frame_id != dcp.FRAME_ID_IDENTIFY_REQ or service != dcp.SERVICE_IDENTIFY or stype != dcp.TYPE_REQUEST:
        return None
    data = frame[26:26 + dlen]
    opt, sub, blen = struct.unpack(">BBH", data[:4])
    if (opt, sub) == (dcp.OPT_ALL, dcp.OPT_ALL):
        return xid
    if (opt, sub) == (dcp.OPT_DEVPROP, dcp.SUB_NAME) and data[4:4 + blen].decode("latin-1") == name:
        return xid
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iface", default="eth0")
    ap.add_argument("--config", required=True)
    a = ap.parse_args()
    with open(a.config) as f:
        cfg = json.load(f)
    mac = if_mac(a.iface)
    s = open_raw(a.iface, dcp.ETH_P_PN)
    blocks = blocks_for(cfg, mac)
    print(f"dcp device {cfg['nameOfStation']} on {a.iface}", flush=True)
    while True:
        select.select([s], [], [])
        try:
            frame = s.recv(2048)
        except BlockingIOError:
            continue
        xid = is_identify_for_me(frame, cfg["nameOfStation"])
        if xid is None:
            continue
        time.sleep(random.uniform(0, 0.01))  # devices spread their answers (ResponseDelay)
        s.send(dcp.build_identify_response(frame[6:12], mac, xid, blocks))


if __name__ == "__main__":
    main()
