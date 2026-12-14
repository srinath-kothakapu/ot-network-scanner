"""Simulated SNMPv2c agent: system group plus one ENTITY-MIB entry.

Used for the "managed switch" in the lab. The real net-snmp agent in the
lab doesn't implement ENTITY-MIB, so I needed my own for a device that does.
It answers GET only, community "public".
"""
import argparse
import asyncio
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from netscan import ber, snmp  # noqa: E402


def build_response(req: bytes, mib: dict[str, bytes], community: bytes) -> bytes | None:
    tag, msg, _ = ber.read_tlv(req)
    _, version, p = ber.read_tlv(msg)
    _, comm, p = ber.read_tlv(msg, p)
    pdu_tag, pdu, _ = ber.read_tlv(msg, p)
    if comm != community or pdu_tag != snmp.GET_REQUEST:
        return None  # real agents stay silent on a wrong community
    _, rid, p = ber.read_tlv(pdu)
    _, _, p = ber.read_tlv(pdu, p)
    _, _, p = ber.read_tlv(pdu, p)
    _, vbl, _ = ber.read_tlv(pdu, p)
    out, q = [], 0
    while q < len(vbl):
        _, vb, q = ber.read_tlv(vbl, q)
        _, oid_raw, _ = ber.read_tlv(vb)
        oid = ber.dec_oid(oid_raw)
        val = mib.get(oid, ber.tlv(ber.NO_SUCH_OBJECT, b""))
        out.append(ber.enc_seq(ber.tlv(ber.OID, oid_raw), val))
    resp_pdu = ber.enc_seq(ber.tlv(ber.INTEGER, rid), ber.enc_int(0), ber.enc_int(0),
                           ber.enc_seq(*out), tag=snmp.GET_RESPONSE)
    return ber.enc_seq(ber.tlv(ber.INTEGER, version), ber.enc_str(comm), resp_pdu)


def make_mib(cfg: dict) -> dict[str, bytes]:
    mib = {}
    for k, oid in {**snmp.SYS, **snmp.ENTITY}.items():
        if k in cfg:
            mib[oid] = ber.enc_oid(cfg[k]) if k == "sysObjectID" else ber.enc_str(cfg[k])
    mib["1.3.6.1.2.1.1.3.0"] = ber.enc_int(123456, tag=ber.TIMETICKS)  # sysUpTime
    return mib


class Agent(asyncio.DatagramProtocol):
    def __init__(self, mib, community):
        self.mib, self.community = mib, community

    def connection_made(self, transport):
        self.t = transport

    def datagram_received(self, data, addr):
        try:
            resp = build_response(data, self.mib, self.community)
        except ber.BERError:
            return
        if resp:
            self.t.sendto(resp, addr)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=161)
    ap.add_argument("--config", required=True, help="JSON with sysDescr, sysName, mfgName, ...")
    a = ap.parse_args()
    with open(a.config) as f:
        cfg = json.load(f)
    loop = asyncio.get_running_loop()
    await loop.create_datagram_endpoint(lambda: Agent(make_mib(cfg), b"public"), local_addr=(a.bind, a.port))
    print(f"snmp agent on {a.bind}:{a.port}", flush=True)
    await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
