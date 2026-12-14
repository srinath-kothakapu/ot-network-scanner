"""Simulated Modbus TCP device.

With an identity, it runs a pymodbus server (an independent Modbus
implementation, so my client isn't only tested against my own code).
With --no-fc43 it is a minimal server of my own that answers function 3
but returns exception 01 for function 43, like many drives and older
meters do.
"""
import argparse
import asyncio
import json
import struct


async def run_pymodbus(bind, port, ident):
    from pymodbus.datastore import ModbusDeviceContext, ModbusSequentialDataBlock, ModbusServerContext
    from pymodbus.pdu.device import ModbusDeviceIdentification
    from pymodbus.server import StartAsyncTcpServer

    identity = ModbusDeviceIdentification(info_name={
        "VendorName": ident["vendorName"],
        "ProductCode": ident["productCode"],
        "MajorMinorRevision": ident["revision"],
        "VendorUrl": ident.get("vendorUrl", ""),
        "ProductName": ident.get("productName", ""),
        "ModelName": ident.get("modelName", ""),
    })
    store = ModbusDeviceContext(hr=ModbusSequentialDataBlock(1, [0] * 100))
    ctx = ModbusServerContext(devices=store, single=True)
    print(f"pymodbus server on {bind}:{port}", flush=True)
    await StartAsyncTcpServer(context=ctx, identity=identity, address=(bind, port))


async def handle_plain(reader, writer):
    try:
        while True:
            hdr = await reader.readexactly(7)
            tid, _proto, ln, unit = struct.unpack(">HHHB", hdr)
            pdu = await reader.readexactly(ln - 1)
            fc = pdu[0]
            if fc == 3 and len(pdu) >= 5:
                _, count = struct.unpack(">HH", pdu[1:5])
                count = min(count, 125)
                resp = bytes([3, count * 2]) + b"\x00\x00" * count
            else:
                resp = bytes([fc | 0x80, 0x01])  # illegal function
            writer.write(struct.pack(">HHHB", tid, 0, len(resp) + 1, unit) + resp)
            await writer.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    finally:
        writer.close()


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=502)
    ap.add_argument("--config", help="JSON identity: vendorName, productCode, revision, ...")
    ap.add_argument("--no-fc43", action="store_true")
    a = ap.parse_args()
    if a.no_fc43:
        srv = await asyncio.start_server(handle_plain, a.bind, a.port)
        print(f"plain modbus server (no FC43) on {a.bind}:{a.port}", flush=True)
        async with srv:
            await srv.serve_forever()
    else:
        with open(a.config) as f:
            await run_pymodbus(a.bind, a.port, json.load(f))


if __name__ == "__main__":
    asyncio.run(main())
