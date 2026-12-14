"""Opens TCP ports and accepts connections, nothing else. Stands in for a device
whose protocols the scanner doesn't support yet (here: an HMI with S7comm and a web UI)."""
import argparse
import asyncio
import contextlib


async def handle(reader, writer):
    with contextlib.suppress(asyncio.TimeoutError, ConnectionError):
        await asyncio.wait_for(reader.read(1024), 5)
    writer.close()


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("ports", type=int, nargs="+")
    a = ap.parse_args()
    servers = [await asyncio.start_server(handle, a.bind, p) for p in a.ports]
    print(f"listening on {a.ports}", flush=True)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
