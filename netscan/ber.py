"""Minimal ASN.1 BER encoder/decoder, enough for SNMPv2c.

I wrote this instead of using pysnmp because I wanted to see what actually
goes over the wire. Only the types SNMP needs are supported.
"""

INTEGER = 0x02
OCTET_STRING = 0x04
NULL = 0x05
OID = 0x06
SEQUENCE = 0x30
IP_ADDRESS = 0x40
COUNTER32 = 0x41
GAUGE32 = 0x42
TIMETICKS = 0x43
COUNTER64 = 0x46
NO_SUCH_OBJECT = 0x80
NO_SUCH_INSTANCE = 0x81
END_OF_MIB_VIEW = 0x82


class BERError(ValueError):
    pass


def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def enc_int(v: int, tag: int = INTEGER) -> bytes:
    n = 1
    while True:
        try:
            b = v.to_bytes(n, "big", signed=True)
            break
        except OverflowError:
            n += 1
    return tlv(tag, b)


def enc_str(s: bytes | str) -> bytes:
    if isinstance(s, str):
        s = s.encode()
    return tlv(OCTET_STRING, s)


def enc_null() -> bytes:
    return b"\x05\x00"


def enc_oid(oid: str) -> bytes:
    parts = [int(p) for p in oid.strip(".").split(".")]
    if len(parts) < 2:
        raise BERError(f"OID too short: {oid}")
    out = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return tlv(OID, bytes(out))


def enc_seq(*items: bytes, tag: int = SEQUENCE) -> bytes:
    return tlv(tag, b"".join(items))


def read_tlv(data: bytes, pos: int = 0):
    """Return (tag, value, next_pos)."""
    if pos + 2 > len(data):
        raise BERError("truncated TLV header")
    tag = data[pos]
    ln = data[pos + 1]
    pos += 2
    if ln & 0x80:
        nb = ln & 0x7F
        if nb == 0 or nb > 4 or pos + nb > len(data):
            raise BERError("bad length")
        ln = int.from_bytes(data[pos:pos + nb], "big")
        pos += nb
    if pos + ln > len(data):
        raise BERError("value runs past end of data")
    return tag, data[pos:pos + ln], pos + ln


def dec_int(v: bytes) -> int:
    return int.from_bytes(v, "big", signed=True) if v else 0


def dec_uint(v: bytes) -> int:
    return int.from_bytes(v, "big", signed=False) if v else 0


def dec_oid(v: bytes) -> str:
    if not v:
        raise BERError("empty OID")
    parts = [v[0] // 40, v[0] % 40] if v[0] < 80 else [2, v[0] - 80]
    n = 0
    for b in v[1:]:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


def decode_value(tag: int, v: bytes):
    if tag == INTEGER:
        return dec_int(v)
    if tag == OCTET_STRING:
        return v
    if tag == OID:
        return dec_oid(v)
    if tag == NULL:
        return None
    if tag == IP_ADDRESS:
        return ".".join(str(b) for b in v)
    if tag in (COUNTER32, GAUGE32, TIMETICKS, COUNTER64):
        return dec_uint(v)
    if tag in (NO_SUCH_OBJECT, NO_SUCH_INSTANCE, END_OF_MIB_VIEW):
        return None
    return v
