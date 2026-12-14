"""Command line: python -m netscan 10.20.0.0/24 -i br-lab -o out/"""
import argparse
import asyncio
import os
import sys
import time

from . import report
from .scanner import scan


def main(argv=None):
    ap = argparse.ArgumentParser(prog="netscan", description="Find and identify devices in an OT network.")
    ap.add_argument("network", help="subnet to scan, e.g. 192.168.0.0/24")
    ap.add_argument("-i", "--interface", help="interface for ARP and PROFINET DCP (needs root). "
                    "Without it every address is probed over IP only.")
    ap.add_argument("-c", "--community", default="public", help="SNMP community (default: public)")
    ap.add_argument("-u", "--unit", type=int, default=1, help="Modbus unit ID (default: 1)")
    ap.add_argument("-t", "--timeout", type=float, default=1.0, help="per-request timeout in s")
    ap.add_argument("-o", "--out", help="directory for inventory.json, inventory.csv and report.md")
    a = ap.parse_args(argv)

    t0 = time.monotonic()
    log = lambda m: print(m, file=sys.stderr)  # noqa: E731
    records = asyncio.run(scan(a.network, a.interface, a.community, a.unit, a.timeout, log=log))
    log(f"done in {time.monotonic() - t0:.1f} s\n")
    md = report.to_markdown(records)
    print(md)
    if a.out:
        os.makedirs(a.out, exist_ok=True)
        for name, text in (("inventory.json", report.to_json(records)),
                           ("inventory.csv", report.to_csv(records)), ("report.md", md)):
            with open(os.path.join(a.out, name), "w") as f:
                f.write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
