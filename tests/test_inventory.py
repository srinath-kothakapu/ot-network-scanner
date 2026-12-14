from netscan.inventory import is_identified, merge
from netscan.report import to_csv, to_markdown

PLC_OPCUA = {"manufacturerName": "ACME", "productName": "PLC 1", "softwareVersion": "V2.0",
             "buildNumber": "17", "securityPolicies": ["None", "Basic256Sha256"], "anonymousLogin": True}


def test_opcua_wins_over_modbus():
    r = merge("10.0.0.5", modbus={"vendorName": "acme", "productCode": "P-1", "revision": "1.9"}, opcua=PLC_OPCUA)
    assert r["vendor"] == "ACME" and r["firmware"] == "V2.0 (build 17)"
    assert r["article"] == "P-1"                    # only Modbus has an order number
    assert r["sources"] == {"vendor": "OPC UA", "model": "OPC UA", "firmware": "OPC UA", "article": "Modbus"}
    assert is_identified(r) and r["gaps"] == []


def test_security_findings():
    r = merge("10.0.0.5", opcua=PLC_OPCUA, snmp={"sysName": "x"}, open_ports=[23])
    assert "OPC UA allows anonymous login" in r["findings"]
    assert "OPC UA offers SecurityPolicy None" in r["findings"]
    assert "SNMP answers to community 'public'" in r["findings"]
    assert "Telnet open" in r["findings"]


def test_modbus_without_fc43_is_a_gap():
    r = merge("10.0.0.9", modbus={"modbus_error": "exception 01 (illegal function)"}, open_ports=[502])
    assert not is_identified(r)
    assert any("function 43" in g for g in r["gaps"])


def test_snmp_without_entity_mib_mentions_enterprise_number():
    r = merge("10.0.0.2", snmp={"sysName": "r1", "sysObjectID": "1.3.6.1.4.1.8072.3.2.10"})
    assert any("ENTITY-MIB" in g and "8072" in g for g in r["gaps"])


def test_unknown_host_gets_port_hints():
    r = merge("10.0.0.40", mac="02:00:00:00:00:40", open_ports=[80, 102])
    assert r["protocols"] == []
    assert "S7comm" in r["gaps"][0] and "HTTP" in r["gaps"][0]


def test_dcp_only_device_without_ip():
    r = merge(None, dcp={"mac": "02:00:00:00:00:33", "ip": "0.0.0.0", "nameOfStation": "io-3",
                         "typeOfStation": "IO 8DO", "vendorId": "0x0ABC", "deviceId": "0x0204"})
    assert r["ip"] is None and r["name"] == "io-3" and r["model"] == "IO 8DO"
    assert r["vendor"] == "PROFINET vendor 0x0ABC"
    assert any("I&M0" in g for g in r["gaps"])


def test_reports_handle_missing_values():
    recs = [merge("10.0.0.5", opcua=PLC_OPCUA), merge("10.0.0.40", open_ports=[80])]
    md = to_markdown(recs)
    assert "2 devices found, 1 fully identified" in md
    csv = to_csv(recs)
    assert csv.splitlines()[0].startswith("ip,mac,name,vendor")
    assert len(csv.splitlines()) == 3
