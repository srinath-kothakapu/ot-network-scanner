"""End-to-end: scan the virtual lab and compare with what the devices really are.

Needs root and a running lab (sudo lab/lab.sh up). Skipped otherwise.
"""
import asyncio
import os
import subprocess

import pytest

from netscan.inventory import is_identified
from netscan.scanner import scan

pytestmark = pytest.mark.skipif(
    os.geteuid() != 0 or subprocess.run(["ip", "link", "show", "br-lab"], capture_output=True).returncode != 0,
    reason="needs root and the lab (sudo lab/lab.sh up)")

# what the lab devices are configured as (lab/config)
EXPECTED = {
    "10.20.0.11": {"vendor": "Example Networks GmbH", "model": "IES-8TX-24V", "firmware": "V2.4.1"},
    "10.20.0.21": {"vendor": "Example Automation AG", "model": "EXA-PLC 3100", "article": "3100-CPU-01",
                   "firmware": "V3.1.2 (build 1187)", "name": "plc-line1"},
    "10.20.0.31": {"vendor": "Example Metering", "model": "Energy meter EM340", "article": "EM-340-TCP",
                   "firmware": "1.07"},
}


@pytest.fixture(scope="module")
def records():
    return asyncio.run(scan("10.20.0.0/24", "br-lab", log=lambda m: None))


def by_ip(records):
    return {r["ip"]: r for r in records if r["ip"]}


def test_finds_every_device(records):
    assert set(by_ip(records)) == {"10.20.0.2", "10.20.0.11", "10.20.0.21", "10.20.0.23",
                                   "10.20.0.31", "10.20.0.32", "10.20.0.40"}
    no_ip = [r for r in records if not r["ip"]]
    assert [r["name"] for r in no_ip] == ["io-station-3"]


def test_identified_devices_are_correct(records):
    recs = by_ip(records)
    for ip, exp in EXPECTED.items():
        assert is_identified(recs[ip]), ip
        for k, v in exp.items():
            assert recs[ip][k] == v, (ip, k)


def test_plc_seen_on_three_protocols(records):
    plc = by_ip(records)["10.20.0.21"]
    assert plc["protocols"] == ["Modbus TCP", "OPC UA", "PROFINET DCP"]
    assert plc["profinet_role"] == "IO-Controller"


def test_every_gap_has_a_reason(records):
    recs = by_ip(records)
    assert "ENTITY-MIB" in recs["10.20.0.2"]["gaps"][0]
    assert "function 43" in recs["10.20.0.32"]["gaps"][0]
    assert "S7comm" in recs["10.20.0.40"]["gaps"][0]
    assert "I&M0" in recs["10.20.0.23"]["gaps"][0]
    io3 = next(r for r in records if not r["ip"])
    assert io3["gaps"][0] == "PROFINET device has no IP address set"
    for r in records:
        assert is_identified(r) or r["gaps"], r["ip"]
