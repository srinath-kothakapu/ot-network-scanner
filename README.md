# OT network scanner

[![ci](https://github.com/srinath-kothakapu/ot-network-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/srinath-kothakapu/ot-network-scanner/actions/workflows/ci.yml)

A scanner for industrial networks: it finds the devices in a subnet and works out what they are (vendor, model, order number, firmware version) by asking each one over the protocols it speaks. The result is an inventory as JSON, CSV and a Markdown report. For every device it can't fully identify, it says why.

I wanted to understand how you get from "there is something at 10.20.0.32" to "this is model X with firmware Y". That's the question behind vulnerability management for machines: a CVE only matters if you know which firmware runs where.

**Status:** I don't have PLCs or managed switches at home, so I built a virtual lab instead (below). Every device runs in its own Linux network namespace on a real Ethernet bridge, so the scanner sees real ARP, real UDP/TCP and real Layer-2 PROFINET frames. One device is the real net-snmp agent; the others are simulated by me or by other libraries (pymodbus, asyncua). It has not been run against real industrial hardware yet.

## What it asks

| Step | Protocol | What it gets |
|---|---|---|
| 1. Find hosts | ARP sweep (raw socket) | every IP device in the subnet, with MAC. PLCs often ignore ping, but they have to answer ARP. |
| 2. Find PROFINET devices | PROFINET DCP Identify All (EtherType 0x8892) | NameOfStation, type, VendorID/DeviceID, role, IP settings. Also finds devices **without an IP address**. |
| 3. Per host | SNMPv2c GET | sysDescr, sysName, sysObjectID, and from the ENTITY-MIB: manufacturer, model, serial number, software version |
| | Modbus TCP function 43 / MEI 14 | VendorName, ProductCode, MajorMinorRevision (and product/model name if supported) |
| | OPC UA | endpoint list (security policies, anonymous login), then BuildInfo: manufacturer, product, software version, build number |
| | TCP port check | 102 (S7comm), 44818 (EtherNet/IP), 2404 (IEC 104), 20000 (DNP3), 80/443/22/23 — as hints when nothing else answers |

Then everything about one host is merged into one record. If two protocols disagree, I take OPC UA first, then Modbus, then SNMP, because BuildInfo and Modbus device ID are written by the manufacturer for exactly this purpose. Each record stores which protocol each field came from, so a wrong value can be traced back.

I wrote the SNMP (BER encoding), Modbus, ARP and DCP code myself, because I wanted to know what goes over the wire. For OPC UA I use [asyncua](https://github.com/FreeOpcUa/opcua-asyncio); the binary protocol with its secure channel would have been a project of its own.

## The lab

```text
                      br-lab 10.20.0.0/24 (Linux bridge)
  scanner 10.20.0.1 ──┤
                      ├── router   10.20.0.2   real net-snmp agent, system group only
                      ├── switch   10.20.0.11  SNMP with ENTITY-MIB (my agent)
                      ├── plc      10.20.0.21  OPC UA (asyncua) + Modbus ID (pymodbus) + PROFINET DCP
                      ├── io2      10.20.0.23  PROFINET IO device, DCP only
                      ├── io3      no IP       PROFINET IO device, IP not set yet
                      ├── meter    10.20.0.31  Modbus with device ID (pymodbus)
                      ├── drive    10.20.0.32  Modbus without function 43 (exception 01)
                      └── hmi      10.20.0.40  only ports 80 and 102 open
```

Each device is a network namespace with a veth cable to the bridge (`lab/lab.sh`). The devices are chosen so that every path in the scanner is used, including the ones where identification fails. The vendor names are made up.

## Result of a lab scan

From `tools/lab_scan.sh`, the full output is in [docs/lab_report.md](docs/lab_report.md) and [docs/lab_inventory.json](docs/lab_inventory.json). The scan of the /24 takes about 6 s.

| IP | Name | Vendor | Model | Article | Firmware | Protocols |
|---|---|---|---|---|---|---|
| 10.20.0.2 | edge-router | – | – | – | – | SNMP |
| 10.20.0.11 | sw-line1 | Example Networks GmbH | IES-8TX-24V | IES-8TX-24V | V2.4.1 | SNMP |
| 10.20.0.21 | plc-line1 | Example Automation AG | EXA-PLC 3100 | 3100-CPU-01 | V3.1.2 (build 1187) | Modbus TCP, OPC UA, PROFINET DCP |
| 10.20.0.23 | io-station-2 | PROFINET vendor 0x0ABC | EXA-IO 16DI | – | – | PROFINET DCP |
| 10.20.0.31 | – | Example Metering | Energy meter EM340 | EM-340-TCP | 1.07 | Modbus TCP |
| 10.20.0.32 | – | – | – | – | – | Modbus TCP |
| 10.20.0.40 | – | – | – | – | – | – |
| – (no IP) | io-station-3 | PROFINET vendor 0x0ABC | EXA-IO 8DO | – | – | PROFINET DCP |

8 devices found, 3 fully identified. The interesting part is the other 5, and why:

- **10.20.0.2:** SNMP has only the system group, no ENTITY-MIB. The vendor could still come from the enterprise number in sysObjectID (8072 = net-snmp), but I don't have a lookup table yet.
- **10.20.0.23 and the device without IP:** PROFINET DCP gives name, type and IDs, but not the firmware. That is in the I&M0 record, which needs a record read over DCE/RPC.
- **10.20.0.32:** the drive speaks Modbus but answers function 43 with exception 01. Modbus alone can't say what it is.
- **10.20.0.40:** nothing the scanner understands answered. Port 102 suggests a Siemens S7 device, so S7comm (SZL read) would be the next protocol to add.
- **The device without IP** is only found because DCP works on Layer 2. An IP-only scanner would miss it completely.

The scan also notes things that matter for security anyway: two devices answer SNMP with the default community `public`, and the PLC's OPC UA server allows anonymous login with SecurityPolicy None.

## Checked with Wireshark

`tools/lab_scan.sh` records the whole scan with tcpdump. Then `tools/check_capture.py` lets Wireshark's own dissectors (tshark) decode it, independently of my code:

```text
packets decoded by Wireshark: arp 274, snmp 28, modbus 6, opcua 28, pn_dcp 4
PROFINET devices (Wireshark = netscan): 3
Modbus identities checked: 2
OK: no malformed packets, values match
```

So my SNMP, Modbus and DCP packets are valid as far as Wireshark is concerned, and it reads the same NameOfStation, VendorID/DeviceID and Modbus product codes as my parser. The capture is in [docs/lab_scan.pcap](docs/lab_scan.pcap) if you want to open it in Wireshark.

I also checked the SNMP code in both directions against net-snmp: my client against the real `snmpd`, and the real `snmpget` against my agent.

## Tests

- **36 unit tests** (`tests/test_protocols.py`, `tests/test_inventory.py`): BER encoding against textbook bytes, the parsers against **real packets from the capture** (answers from net-snmp, pymodbus and the DCP device), VLAN-tagged DCP frames, Modbus exceptions and "more follows", padding of odd DCP blocks, and the merge and gap logic.
- **4 end-to-end tests** (`tests/test_lab_scan.py`): scan the lab and compare with the lab configuration. Every device must be found, the identified ones must be exactly right, and every device that isn't identified must have a reason.

GitHub Actions runs the unit tests and ruff on every push. A second job sets up the lab on the runner (with sudo), scans it, checks the capture with tshark, runs the end-to-end tests and keeps the report and the pcap as an artifact.

## Run it

```bash
pip install -r requirements.txt
sudo apt install snmpd tshark tcpdump     # only for the lab

# unit tests
pytest

# lab: start, scan with capture + Wireshark check, stop
sudo tools/lab_scan.sh out

# or by hand
sudo lab/lab.sh up
sudo python3 -m netscan 10.20.0.0/24 -i br-lab -o out/
sudo lab/lab.sh down
```

Without `-i` the scanner skips ARP and DCP (no root needed) and probes every address over IP only.

**On a real network:** only scan networks you are allowed to scan. The scanner only reads (SNMP GET, Modbus function 43, OPC UA reads, DCP Identify) and never writes. But some old devices still react badly to unexpected traffic, so in a running plant I would ask before scanning.

## What I'd do next

- **PROFINET I&M0 read** over DCE/RPC, to get order number and firmware from PROFINET devices.
- **S7comm** (SZL read) for Siemens S7, since port 102 is open on so many devices.
- **EtherCAT:** EtherCAT slaves aren't on the IP network at all. The scanner would have to go through the master, or read the slave EEPROM (vendor ID, product code, revision) on the EtherCAT segment itself.
- **Enterprise number lookup** for sysObjectID, so even a plain SNMP agent gives a vendor.
- **Real hardware:** a used PLC, a managed switch and an energy meter, to see how far the lab results hold.
- **CVE matching:** compare the inventory with vulnerability databases. That's the step where the inventory becomes useful.

## Files

```text
netscan/        the scanner: arp, dcp, snmp + ber, modbus, opcua_probe, inventory (merge, gaps), report, CLI
lab/            lab.sh (namespaces + bridge), device simulators, device configs
tests/          unit tests, end-to-end lab tests, tests/data = real packets from a capture
tools/          lab_scan.sh (scan with capture), check_capture.py (tshark check)
docs/           report, inventory and pcap of a lab scan
```

Srinath Reddy Kothakapu, M.Sc. Sensor Systems Technology, Hochschule Karlsruhe
