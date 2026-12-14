"""PROFINET DCP (Discovery and Configuration Protocol), Identify All.

DCP runs directly on Ethernet (EtherType 0x8892), not on IP. One multicast
"Identify All" request and every PROFINET device in the broadcast domain
answers with its NameOfStation, VendorID/DeviceID, role and IP settings,
even if its IP address is wrong or not set at all.

What DCP does not give you is the firmware version or the order number.
Those are in the I&M0 record, which needs a PROFINET read over DCE/RPC.
That part isn't done yet (see README).
"""
import os
import select
import struct
import time

from .rawsock import if_mac, mac_str, open_raw

ETH_P_PN = 0x8892
DCP_MULTICAST = bytes.fromhex("010ecf000000")
FRAME_ID_IDENTIFY_REQ = 0xFEFE
FRAME_ID_IDENTIFY_RESP = 0xFEFF
SERVICE_IDENTIFY = 0x05
TYPE_REQUEST = 0x00
TYPE_RESPONSE_OK = 0x01

OPT_IP, OPT_DEVPROP, OPT_ALL = 0x01, 0x02, 0xFF
SUB_IP_MAC, SUB_IP_PARAM = 0x01, 0x02
SUB_VENDOR, SUB_NAME, SUB_DEVICE_ID, SUB_ROLE, SUB_OPTIONS, SUB_ALIAS, SUB_INSTANCE = 1, 2, 3, 4, 5, 6, 7
ROLES = {0x01: "IO-Device", 0x02: "IO-Controller", 0x04: "IO-Multidevice", 0x08: "PN-Supervisor"}


def build_identify_all(src_mac: bytes, xid: int, response_delay: int = 1) -> bytes:
    block = struct.pack(">BBH", OPT_ALL, OPT_ALL, 0)
    dcp = struct.pack(">HBBIHH", FRAME_ID_IDENTIFY_REQ, SERVICE_IDENTIFY, TYPE_REQUEST,
                      xid, response_delay, len(block)) + block
    frame = DCP_MULTICAST + src_mac + struct.pack(">H", ETH_P_PN) + dcp
    return frame.ljust(60, b"\x00")


def build_block(option: int, sub: int, data: bytes, block_info: int = 0) -> bytes:
    body = struct.pack(">H", block_info) + data
    blk = struct.pack(">BBH", option, sub, len(body)) + body
    return blk + (b"\x00" if len(body) % 2 else b"")


def build_identify_response(dst_mac: bytes, src_mac: bytes, xid: int, blocks: list[bytes]) -> bytes:
    data = b"".join(blocks)
    dcp = struct.pack(">HBBIHH", FRAME_ID_IDENTIFY_RESP, SERVICE_IDENTIFY, TYPE_RESPONSE_OK, xid, 0, len(data)) + data
    return (dst_mac + src_mac + struct.pack(">H", ETH_P_PN) + dcp).ljust(60, b"\x00")


def parse_frame(frame: bytes):
    """Parse an Ethernet frame. Returns dict for an Identify response, else None.

    Handles an optional 802.1Q VLAN tag, which many PROFINET devices add
    (priority tagging) even on untagged ports.
    """
    if len(frame) < 14:
        return None
    src = frame[6:12]
    et, p = struct.unpack(">H", frame[12:14])[0], 14
    if et == 0x8100:
        if len(frame) < 18:
            return None
        et, p = struct.unpack(">H", frame[16:18])[0], 18
    if et != ETH_P_PN or len(frame) < p + 12:
        return None
    frame_id, service, stype, xid, _resv, dlen = struct.unpack(">HBBIHH", frame[p:p + 12])
    if frame_id != FRAME_ID_IDENTIFY_RESP or service != SERVICE_IDENTIFY or stype != TYPE_RESPONSE_OK:
        return None
    data = frame[p + 12:p + 12 + dlen]
    dev = {"mac": mac_str(src), "xid": xid}
    q = 0
    while q + 4 <= len(data):
        opt, sub, blen = struct.unpack(">BBH", data[q:q + 4])
        body = data[q + 4:q + 4 + blen]
        q += 4 + blen + (blen % 2)
        if len(body) < 2:
            continue
        val = body[2:]  # skip BlockInfo
        if opt == OPT_DEVPROP and sub == SUB_VENDOR:
            dev["typeOfStation"] = val.decode("latin-1").rstrip("\x00 ")
        elif opt == OPT_DEVPROP and sub == SUB_NAME:
            dev["nameOfStation"] = val.decode("latin-1").rstrip("\x00 ")
        elif opt == OPT_DEVPROP and sub == SUB_DEVICE_ID and len(val) >= 4:
            vid, did = struct.unpack(">HH", val[:4])
            dev["vendorId"] = f"0x{vid:04X}"
            dev["deviceId"] = f"0x{did:04X}"
        elif opt == OPT_DEVPROP and sub == SUB_ROLE and val:
            dev["role"] = ", ".join(n for b, n in ROLES.items() if val[0] & b) or f"0x{val[0]:02X}"
        elif opt == OPT_DEVPROP and sub == SUB_INSTANCE and len(val) >= 2:
            dev["instance"] = f"{val[0]}.{val[1]}"
        elif opt == OPT_IP and sub == SUB_IP_PARAM and len(val) >= 12:
            dev["ip"], dev["netmask"], dev["gateway"] = (".".join(map(str, val[i:i + 4])) for i in (0, 4, 8))
    return dev


def identify_all(ifname: str, wait=2.0):
    """Send one Identify All and collect the answers. Returns a list of dicts."""
    s = open_raw(ifname, ETH_P_PN)
    xid = int.from_bytes(os.urandom(4), "big")
    found = {}
    try:
        s.send(build_identify_all(if_mac(ifname), xid))
        end = time.monotonic() + wait
        while time.monotonic() < end:
            r, _, _ = select.select([s], [], [], 0.1)
            if not r:
                continue
            while True:
                try:
                    frame = s.recv(2048)
                except BlockingIOError:
                    break
                dev = parse_frame(frame)
                if dev and dev["xid"] == xid:
                    dev.pop("xid")
                    found[dev["mac"]] = dev
    finally:
        s.close()
    return list(found.values())
