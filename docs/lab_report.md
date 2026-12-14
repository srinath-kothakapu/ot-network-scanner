**8 devices found, 3 fully identified (vendor, model and firmware), 5 with gaps.**

| IP | MAC | Name | Vendor | Model | Article | Firmware | Protocols |
|---|---|---|---|---|---|---|---|
| 10.20.0.2 | 02:00:00:20:00:02 | edge-router | – | – | – | – | SNMP |
| 10.20.0.11 | 02:00:00:20:00:11 | sw-line1 | Example Networks GmbH | IES-8TX-24V | IES-8TX-24V | V2.4.1 | SNMP |
| 10.20.0.21 | 02:00:00:20:00:21 | plc-line1 | Example Automation AG | EXA-PLC 3100 | 3100-CPU-01 | V3.1.2 (build 1187) | Modbus TCP, OPC UA, PROFINET DCP |
| 10.20.0.23 | 02:00:00:20:00:23 | io-station-2 | PROFINET vendor 0x0ABC | EXA-IO 16DI | – | – | PROFINET DCP |
| 10.20.0.31 | 02:00:00:20:00:31 | – | Example Metering | Energy meter EM340 | EM-340-TCP | 1.07 | Modbus TCP |
| 10.20.0.32 | 02:00:00:20:00:32 | – | – | – | – | – | Modbus TCP |
| 10.20.0.40 | 02:00:00:20:00:40 | – | – | – | – | – |  |
| – | 02:00:00:20:00:33 | io-station-3 | PROFINET vendor 0x0ABC | EXA-IO 8DO | – | – | PROFINET DCP |

**Gaps** (why a device is not fully identified):

- 10.20.0.2: SNMP has only the system group, no ENTITY-MIB (no model/firmware); vendor could come from IANA enterprise number 8072 in sysObjectID
- 10.20.0.23: PROFINET DCP gives no firmware; needs an I&M0 record read (not implemented yet)
- 10.20.0.32: Modbus device does not identify itself (function 43: exception 01 (illegal function))
- 10.20.0.40: no supported protocol answered; open ports suggest: HTTP, S7comm / ISO-TSAP (Siemens S7)
- 02:00:00:20:00:33: PROFINET device has no IP address set; PROFINET DCP gives no firmware; needs an I&M0 record read (not implemented yet)

**Findings:**

- 10.20.0.2: SNMP answers to community 'public'
- 10.20.0.11: SNMP answers to community 'public'
- 10.20.0.21: OPC UA allows anonymous login; OPC UA offers SecurityPolicy None
