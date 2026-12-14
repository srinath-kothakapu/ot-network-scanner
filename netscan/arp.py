"""ARP sweep: ask every address in the subnet "who has this IP?".

PLCs and IO devices often ignore ping, but every IP device has to answer
ARP on its own subnet, so this finds hosts that a ping sweep misses.
"""
import ipaddress
import select
import socket
import struct
import time

from .rawsock import if_ipv4, if_mac, mac_str, open_raw

ETH_P_ARP = 0x0806
BROADCAST = b"\xff" * 6


def build_request(src_mac: bytes, src_ip: str, target_ip: str) -> bytes:
    eth = BROADCAST + src_mac + struct.pack(">H", ETH_P_ARP)
    arp = struct.pack(">HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, src_mac,
                      socket.inet_aton(src_ip), b"\x00" * 6, socket.inet_aton(target_ip))
    return eth + arp


def parse_reply(frame: bytes):
    """Return (ip, mac) for an ARP reply, else None."""
    if len(frame) < 42 or frame[12:14] != b"\x08\x06":
        return None
    _htype, ptype, _hlen, _plen, op, sha, spa, _tha, _tpa = struct.unpack(">HHBBH6s4s6s4s", frame[14:42])
    if op != 2 or ptype != 0x0800:
        return None
    return socket.inet_ntoa(spa), mac_str(sha)


def sweep(ifname: str, network: str, wait=1.5, rate_per_s=500):
    """Return {ip: mac} for every address that answered."""
    net = ipaddress.ip_network(network, strict=False)
    src_mac = if_mac(ifname)
    src_ip = if_ipv4(ifname)
    s = open_raw(ifname, ETH_P_ARP)
    found = {}
    try:
        gap = 1.0 / rate_per_s
        for ip in net.hosts():
            ip = str(ip)
            if ip == src_ip:
                continue
            s.send(build_request(src_mac, src_ip, ip))
            _drain(s, found, net)
            time.sleep(gap)
        end = time.monotonic() + wait
        while time.monotonic() < end:
            r, _, _ = select.select([s], [], [], 0.1)
            if r:
                _drain(s, found, net)
    finally:
        s.close()
    return found


def _drain(s, found, net):
    while True:
        try:
            frame = s.recv(2048)
        except BlockingIOError:
            return
        res = parse_reply(frame)
        if res and ipaddress.ip_address(res[0]) in net:
            found[res[0]] = res[1]
