"""Small helpers for Layer-2 work on Linux (AF_PACKET). Needs root or CAP_NET_RAW."""
import fcntl
import socket
import struct

SIOCGIFHWADDR = 0x8927
SIOCGIFADDR = 0x8915
SIOCGIFNETMASK = 0x891B


def _ioctl(ifname: str, req: int) -> bytes:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        return fcntl.ioctl(s.fileno(), req, struct.pack("256s", ifname[:15].encode()))
    finally:
        s.close()


def if_mac(ifname: str) -> bytes:
    return _ioctl(ifname, SIOCGIFHWADDR)[18:24]


def if_ipv4(ifname: str) -> str:
    return socket.inet_ntoa(_ioctl(ifname, SIOCGIFADDR)[20:24])


def if_netmask(ifname: str) -> str:
    return socket.inet_ntoa(_ioctl(ifname, SIOCGIFNETMASK)[20:24])


def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def mac_bytes(s: str) -> bytes:
    return bytes(int(x, 16) for x in s.split(":"))


def open_raw(ifname: str, ethertype: int) -> socket.socket:
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ethertype))
    s.bind((ifname, ethertype))
    s.setblocking(False)
    return s
