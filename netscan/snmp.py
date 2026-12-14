"""SNMPv2c GET over UDP: system group and the first ENTITY-MIB entry.

sysDescr / sysName / sysObjectID are there on almost every managed device.
Article number and firmware are usually only in the ENTITY-MIB
(entPhysicalTable). Many devices don't implement it, which is one of the
gaps the report shows.
"""
import asyncio
import random

from . import ber

SYS = {
    "sysDescr": "1.3.6.1.2.1.1.1.0",
    "sysObjectID": "1.3.6.1.2.1.1.2.0",
    "sysName": "1.3.6.1.2.1.1.5.0",
}
# entPhysicalTable columns, index 1 (usually the chassis)
ENTITY = {
    "hardwareRev": "1.3.6.1.2.1.47.1.1.1.1.8.1",
    "firmwareRev": "1.3.6.1.2.1.47.1.1.1.1.9.1",
    "softwareRev": "1.3.6.1.2.1.47.1.1.1.1.10.1",
    "serialNum": "1.3.6.1.2.1.47.1.1.1.1.11.1",
    "mfgName": "1.3.6.1.2.1.47.1.1.1.1.12.1",
    "modelName": "1.3.6.1.2.1.47.1.1.1.1.13.1",
}

GET_REQUEST = 0xA0
GET_RESPONSE = 0xA2
VERSION_2C = 1


class SNMPError(Exception):
    pass


def build_get(community: str, request_id: int, oids: list[str]) -> bytes:
    varbinds = ber.enc_seq(*(ber.enc_seq(ber.enc_oid(o), ber.enc_null()) for o in oids))
    pdu = ber.enc_seq(ber.enc_int(request_id), ber.enc_int(0), ber.enc_int(0), varbinds, tag=GET_REQUEST)
    return ber.enc_seq(ber.enc_int(VERSION_2C), ber.enc_str(community), pdu)


def parse_response(data: bytes):
    """Return (request_id, error_status, {oid: value}). Missing objects map to None."""
    tag, msg, _ = ber.read_tlv(data)
    if tag != ber.SEQUENCE:
        raise SNMPError("not an SNMP message")
    _, _version, p = ber.read_tlv(msg)
    _, _community, p = ber.read_tlv(msg, p)
    pdu_tag, pdu, _ = ber.read_tlv(msg, p)
    if pdu_tag != GET_RESPONSE:
        raise SNMPError(f"unexpected PDU type 0x{pdu_tag:02x}")
    _, rid, p = ber.read_tlv(pdu)
    _, err, p = ber.read_tlv(pdu, p)
    _, _idx, p = ber.read_tlv(pdu, p)
    _, vbl, _ = ber.read_tlv(pdu, p)
    values = {}
    q = 0
    while q < len(vbl):
        _, vb, q = ber.read_tlv(vbl, q)
        _, oid, r = ber.read_tlv(vb)
        vtag, val, _ = ber.read_tlv(vb, r)
        values[ber.dec_oid(oid)] = ber.decode_value(vtag, val)
    return ber.dec_int(rid), ber.dec_int(err), values


class _Proto(asyncio.DatagramProtocol):
    def __init__(self):
        self.queue = asyncio.Queue()

    def datagram_received(self, data, addr):
        self.queue.put_nowait(data)


async def get(host: str, oids: list[str], community="public", port=161, timeout=1.0, retries=1):
    loop = asyncio.get_running_loop()
    transport, proto = await loop.create_datagram_endpoint(_Proto, remote_addr=(host, port))
    try:
        rid = random.randint(1, 0x7FFFFFFF)
        req = build_get(community, rid, oids)
        for _ in range(retries + 1):
            transport.sendto(req)
            try:
                while True:
                    data = await asyncio.wait_for(proto.queue.get(), timeout)
                    try:
                        got_rid, err, values = parse_response(data)
                    except (ber.BERError, SNMPError):
                        continue  # ignore garbage, keep waiting
                    if got_rid == rid:
                        return err, values
            except asyncio.TimeoutError:
                continue
        return None
    finally:
        transport.close()


def _text(v):
    if isinstance(v, bytes):
        try:
            v = v.decode("utf-8").strip()
        except UnicodeDecodeError:
            v = v.hex()
    return v or None


async def probe(host: str, community="public", timeout=1.0):
    """Return a dict of identity fields, or None if nothing answered on UDP/161."""
    res = await get(host, list(SYS.values()), community, timeout=timeout)
    if res is None:
        return None
    err, values = res
    if err:
        return {"snmp_error": err}
    out = {k: _text(values.get(o)) for k, o in SYS.items()}
    # ENTITY-MIB: in SNMPv2c a missing object comes back as noSuchObject,
    # so one GET for all columns is enough
    res = await get(host, list(ENTITY.values()), community, timeout=timeout)
    if res and not res[0]:
        for k, o in ENTITY.items():
            out[k] = _text(res[1].get(o))
    return out
