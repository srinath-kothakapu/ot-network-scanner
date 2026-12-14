"""Simulated OPC UA server (asyncua) with BuildInfo filled in, like a PLC's built-in server."""
import argparse
import asyncio
import datetime
import json
import logging

from asyncua import Server, ua

logging.getLogger("asyncua").setLevel(logging.ERROR)


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=4840)
    ap.add_argument("--config", required=True)
    a = ap.parse_args()
    with open(a.config) as f:
        cfg = json.load(f)
    server = Server()
    await server.init()
    server.set_endpoint(f"opc.tcp://{a.bind}:{a.port}/")
    server.set_server_name(cfg["productName"])
    server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
    await server.set_build_info(
        product_uri=cfg.get("productUri", "urn:example:plc"),
        manufacturer_name=cfg["manufacturerName"],
        product_name=cfg["productName"],
        software_version=cfg["softwareVersion"],
        build_number=cfg["buildNumber"],
        build_date=datetime.datetime(2026, 3, 1, tzinfo=datetime.timezone.utc),
    )
    async with server:
        print(f"opc ua server on {a.bind}:{a.port}", flush=True)
        await asyncio.Event().wait()


if __name__ == "__main__":
    asyncio.run(main())
