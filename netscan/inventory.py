"""Merge what each protocol said about a host into one inventory record.

Each field takes the first source that has it, in this order. The order is
my own judgement: OPC UA BuildInfo and Modbus device ID are written by the
device maker for exactly this purpose, SNMP sysDescr is often free text.
"""

PORT_HINTS = {
    102: "S7comm / ISO-TSAP (Siemens S7)",
    502: "Modbus TCP",
    4840: "OPC UA",
    44818: "EtherNet/IP",
    20000: "DNP3",
    2404: "IEC 60870-5-104",
    80: "HTTP",
    443: "HTTPS",
    22: "SSH",
    23: "Telnet",
}

FIELDS = ("vendor", "model", "article", "firmware")


def _first(*vals):
    for v in vals:
        if v not in (None, "", []):
            return v
    return None


def merge(ip, mac=None, snmp=None, modbus=None, opcua=None, dcp=None, open_ports=()):
    snmp, modbus, opcua, dcp = snmp or {}, modbus or {}, opcua or {}, dcp or {}
    protocols = []
    if snmp:
        protocols.append("SNMP")
    if modbus:
        protocols.append("Modbus TCP")
    if opcua:
        protocols.append("OPC UA")
    if dcp:
        protocols.append("PROFINET DCP")

    fw_opcua = None
    if opcua.get("softwareVersion"):
        fw_opcua = opcua["softwareVersion"]
        if opcua.get("buildNumber"):
            fw_opcua += f" (build {opcua['buildNumber']})"

    dcp_ip = dcp.get("ip") if dcp.get("ip") not in (None, "0.0.0.0") else None
    rec = {
        "ip": ip or dcp_ip,
        "mac": mac or dcp.get("mac"),
        "name": _first(snmp.get("sysName"), dcp.get("nameOfStation")),
        "vendor": _first(opcua.get("manufacturerName"), modbus.get("vendorName"), snmp.get("mfgName")),
        "model": _first(opcua.get("productName"), modbus.get("productName"), modbus.get("modelName"),
                        snmp.get("modelName"), dcp.get("typeOfStation")),
        "article": _first(modbus.get("productCode"), snmp.get("modelName")),
        "firmware": _first(fw_opcua, modbus.get("revision"), snmp.get("softwareRev"), snmp.get("firmwareRev")),
        "serial": _first(snmp.get("serialNum")),
        "description": _first(snmp.get("sysDescr")),
        "protocols": protocols,
        "open_ports": sorted(open_ports),
        "sources": {},
        "findings": [],
        "gaps": [],
    }
    if dcp.get("vendorId"):
        rec["profinet_id"] = f"VendorID {dcp['vendorId']}, DeviceID {dcp['deviceId']}"
        if rec["vendor"] is None:
            rec["vendor"] = f"PROFINET vendor {dcp['vendorId']}"
    if dcp.get("role"):
        rec["profinet_role"] = dcp["role"]

    # where each field came from, so a wrong value can be traced back
    for field, cands in {
        "vendor": [("OPC UA", opcua.get("manufacturerName")), ("Modbus", modbus.get("vendorName")),
                   ("SNMP", snmp.get("mfgName")), ("DCP", dcp.get("vendorId"))],
        "model": [("OPC UA", opcua.get("productName")), ("Modbus", modbus.get("productName")),
                  ("Modbus", modbus.get("modelName")), ("SNMP", snmp.get("modelName")),
                  ("DCP", dcp.get("typeOfStation"))],
        "firmware": [("OPC UA", fw_opcua), ("Modbus", modbus.get("revision")),
                     ("SNMP", snmp.get("softwareRev")), ("SNMP", snmp.get("firmwareRev"))],
        "article": [("Modbus", modbus.get("productCode")), ("SNMP", snmp.get("modelName"))],
    }.items():
        for src, v in cands:
            if v:
                rec["sources"][field] = src
                break

    # security-relevant things that the scan sees anyway
    if snmp and not snmp.get("snmp_error"):
        rec["findings"].append("SNMP answers to community 'public'")
    if opcua.get("anonymousLogin"):
        rec["findings"].append("OPC UA allows anonymous login")
    if "None" in (opcua.get("securityPolicies") or []):
        rec["findings"].append("OPC UA offers SecurityPolicy None")
    if 23 in rec["open_ports"]:
        rec["findings"].append("Telnet open")

    rec["gaps"] = find_gaps(rec, snmp, modbus, opcua, dcp)
    return rec


def find_gaps(rec, snmp, modbus, opcua, dcp):
    """Explain, per missing field, why the scanner couldn't fill it."""
    gaps = []
    missing = [f for f in ("vendor", "model", "firmware") if not rec.get(f)]
    if not missing:
        return gaps
    if not rec["protocols"]:
        hints = [PORT_HINTS[p] for p in rec["open_ports"] if p in PORT_HINTS]
        if hints:
            gaps.append("no supported protocol answered; open ports suggest: " + ", ".join(hints))
        else:
            gaps.append("host answers ARP but no supported protocol and no known port")
        return gaps
    if modbus.get("modbus_error"):
        gaps.append(f"Modbus device does not identify itself (function 43: {modbus['modbus_error']})")
    if opcua.get("opcua_error"):
        gaps.append(f"OPC UA: {opcua['opcua_error']}")
    if snmp and not any(snmp.get(k) for k in ("mfgName", "modelName", "softwareRev", "firmwareRev")):
        gap = "SNMP has only the system group, no ENTITY-MIB (no model/firmware)"
        oid = snmp.get("sysObjectID") or ""
        if oid.startswith("1.3.6.1.4.1."):
            gap += f"; vendor could come from IANA enterprise number {oid.split('.')[6]} in sysObjectID"
        gaps.append(gap)
    if dcp and "firmware" in missing and not (snmp or modbus or opcua):
        gaps.append("PROFINET DCP gives no firmware; needs an I&M0 record read (not implemented yet)")
    other_ports = [PORT_HINTS[p] for p in rec["open_ports"] if p in (102, 44818, 20000, 2404)]
    if other_ports:
        gaps.append("also open, not parsed yet: " + ", ".join(other_ports))
    if not gaps:
        gaps.append("missing: " + ", ".join(missing))
    return gaps


def is_identified(rec):
    return all(rec.get(f) for f in ("vendor", "model", "firmware"))
