"""Modbus TCP function 43 / MEI type 14: Read Device Identification.

Basic objects (code 01): 0 VendorName, 1 ProductCode, 2 MajorMinorRevision.
Regular objects (code 02) add 3 VendorUrl, 4 ProductName, 5 ModelName,
6 UserApplicationName. A lot of devices don't support function 43 at all
and answer with exception 01 (illegal function); then all we know is that
something speaks Modbus on port 502.
"""
import asyncio
import struct
import contextlib

OBJECT_NAMES = {
    0: "vendorName", 1: "productCode", 2: "revision", 3: "vendorUrl",
    4: "productName", 5: "modelName", 6: "userAppName",
}
EXCEPTIONS = {1: "illegal function", 2: "illegal data address", 3: "illegal data value",
              4: "server device failure", 10: "gateway path unavailable",
              11: "gateway target device failed to respond"}


class ModbusException(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(f"exception {code:02X} ({EXCEPTIONS.get(code, 'unknown')})")


def build_request(tid: int, unit: int, read_code: int, object_id: int) -> bytes:
    pdu = bytes([0x2B, 0x0E, read_code, object_id])
    return struct.pack(">HHHB", tid, 0, len(pdu) + 1, unit) + pdu


def parse_response(pdu: bytes):
    """Parse the PDU (after the MBAP header).

    Returns (more_follows, next_object_id, {object_id: bytes}).
    """
    if not pdu:
        raise ValueError("empty PDU")
    if pdu[0] == 0xAB:
        raise ModbusException(pdu[1] if len(pdu) > 1 else 0)
    if pdu[0] != 0x2B or len(pdu) < 7 or pdu[1] != 0x0E:
        raise ValueError("not a device identification response")
    more, next_id, count = pdu[4], pdu[5], pdu[6]
    objs = {}
    p = 7
    for _ in range(count):
        if p + 2 > len(pdu):
            raise ValueError("object list truncated")
        oid, ln = pdu[p], pdu[p + 1]
        objs[oid] = pdu[p + 2:p + 2 + ln]
        p += 2 + ln
    return more == 0xFF, next_id, objs


async def _read_frame(reader):
    hdr = await reader.readexactly(7)
    _tid, proto, ln, _unit = struct.unpack(">HHHB", hdr)
    if proto != 0 or ln < 2:
        raise ValueError("bad MBAP header")
    return hdr, await reader.readexactly(ln - 1)


async def read_device_id(host: str, port=502, unit=1, timeout=1.5):
    """Return {name: str}. Raises ModbusException if the device refuses."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    try:
        objs = {}
        tid = 1
        for read_code in (2, 1):           # try regular first, fall back to basic
            next_id, objs = 0, {}
            try:
                for _ in range(10):        # follow "more follows" at most 10 times
                    writer.write(build_request(tid, unit, read_code, next_id))
                    await writer.drain()
                    _, pdu = await asyncio.wait_for(_read_frame(reader), timeout)
                    tid += 1
                    more, next_id, part = parse_response(pdu)
                    objs.update(part)
                    if not more:
                        break
                break
            except ModbusException as e:
                if e.code == 3 and read_code == 2:
                    continue           # regular not supported, try basic
                raise
        return {OBJECT_NAMES.get(k, f"object{k}"): v.decode("latin-1").strip() for k, v in objs.items()}
    finally:
        writer.close()
        with contextlib.suppress(Exception):
            await writer.wait_closed()


async def probe(host: str, port=502, unit=1, timeout=1.5):
    """None if port 502 is closed; otherwise a dict (with 'modbus_error' if FC43 failed)."""
    try:
        return await read_device_id(host, port, unit, timeout)
    except (OSError, asyncio.TimeoutError):
        # either the port is closed or the device took the connection but never answered
        return await _open_but_silent(host, port, timeout)
    except ModbusException as e:
        return {"modbus_error": str(e)}
    except (ValueError, asyncio.IncompleteReadError) as e:
        return {"modbus_error": f"bad response: {e}"}


async def _open_but_silent(host, port, timeout):
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        w.close()
        return {"modbus_error": "port 502 open, no answer to function 43"}
    except (OSError, asyncio.TimeoutError):
        return None
