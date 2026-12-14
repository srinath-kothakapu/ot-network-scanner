"""Unit tests for the protocol code. The files in tests/data are real packets
taken from a lab scan with tcpdump (answers from net-snmp, pymodbus and the
DCP device), so the parsers are tested on bytes other software produced."""
import pathlib
import struct

import pytest

from netscan import arp, ber, dcp, modbus, snmp

DATA = pathlib.Path(__file__).parent / "data"


def load(name):
    return bytes.fromhex((DATA / name).read_text().strip())


# ---------- BER ----------

def test_oid_encoding_textbook():
    # sysDescr.0 as every SNMP tutorial shows it
    assert ber.enc_oid("1.3.6.1.2.1.1.1.0") == bytes.fromhex("06082b06010201010100")


def test_oid_multibyte_arcs():
    # 99999 needs three 7-bit groups: 0x86 0x8d 0x1f
    enc = ber.enc_oid("1.3.6.1.4.1.99999.1")
    assert enc == bytes.fromhex("06092b0601040186 8d1f01".replace(" ", ""))
    assert ber.dec_oid(ber.read_tlv(enc)[1]) == "1.3.6.1.4.1.99999.1"


@pytest.mark.parametrize("v", [0, 1, 127, 128, 255, 256, -1, -129, 0x7FFFFFFF, 2**40])
def test_int_roundtrip(v):
    tag, val, _ = ber.read_tlv(ber.enc_int(v))
    assert tag == ber.INTEGER and ber.dec_int(val) == v


def test_long_length_form():
    s = b"x" * 300
    tag, val, nxt = ber.read_tlv(ber.enc_str(s))
    assert val == s and nxt == 304  # tag + 0x82 + 2 length bytes + 300


def test_truncated_data_raises():
    with pytest.raises(ber.BERError):
        ber.read_tlv(bytes.fromhex("0405616263"))  # says 5 bytes, has 3


# ---------- SNMP ----------

def test_get_request_matches_netsnmp_layout():
    # same layout as `snmpget -v2c -c public host sysDescr.0` with request-id 1
    req = snmp.build_get("public", 1, ["1.3.6.1.2.1.1.1.0"])
    assert req == bytes.fromhex(
        "3026020101040670756 26c6963a01902010102010002010030 0e300c06082b060102010101000500".replace(" ", ""))


def test_parse_real_netsnmp_response():
    rid, err, values = snmp.parse_response(load("snmp_response_netsnmp.hex"))
    assert err == 0
    assert values[snmp.SYS["sysName"]] == b"edge-router"
    assert values[snmp.SYS["sysDescr"]] == b"Linux edge router running net-snmp"
    assert values[snmp.SYS["sysObjectID"]] == "1.3.6.1.4.1.8072.3.2.10"  # net-snmp's enterprise number


def test_parse_rejects_request():
    with pytest.raises(snmp.SNMPError):
        snmp.parse_response(snmp.build_get("public", 5, ["1.3.6.1.2.1.1.1.0"]))


# ---------- Modbus ----------

def test_fc43_request_bytes():
    # tid 1, unit 1, read device id, regular objects, start at object 0
    assert modbus.build_request(1, 1, 2, 0) == bytes.fromhex("0001000000050 12b0e0200".replace(" ", ""))


def test_parse_real_pymodbus_response():
    frame = load("modbus_fc43_response_pymodbus.hex")
    more, _next, objs = modbus.parse_response(frame[7:])
    assert not more
    assert objs[0] == b"Example Metering"
    assert objs[1] == b"EM-340-TCP"
    assert objs[2] == b"1.07"


def test_exception_response():
    with pytest.raises(modbus.ModbusException) as e:
        modbus.parse_response(bytes([0xAB, 0x01]))
    assert e.value.code == 1


def test_more_follows_flag():
    pdu = bytes([0x2B, 0x0E, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00, 0x03]) + b"ACM"
    more, nxt, objs = modbus.parse_response(pdu)
    assert more and nxt == 2 and objs == {0: b"ACM"}


def test_truncated_object_list():
    with pytest.raises(ValueError):
        modbus.parse_response(bytes([0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, 0x02, 0x00, 0x01]) + b"A")


# ---------- PROFINET DCP ----------

def test_identify_all_request():
    f = dcp.build_identify_all(bytes.fromhex("020000000001"), xid=0x11223344)
    assert f[:6] == dcp.DCP_MULTICAST
    assert f[12:14] == b"\x88\x92"
    assert f[14:16] == b"\xfe\xfe"                # FrameID Identify multicast request
    assert f[16:18] == b"\x05\x00"                # service Identify, type request
    assert f[18:22] == bytes.fromhex("11223344")  # Xid
    assert f[24:30] == bytes.fromhex("0004ffff0000")  # DCPDataLength 4, block All/All
    assert len(f) == 60                           # padded to minimum Ethernet size


def test_parse_real_dcp_response():
    dev = dcp.parse_frame(load("dcp_identify_response_plc.hex"))
    assert dev["nameOfStation"] == "plc-line1"
    assert dev["typeOfStation"] == "EXA-PLC 3100"
    assert dev["vendorId"] == "0x0ABC" and dev["deviceId"] == "0x0101"
    assert dev["role"] == "IO-Controller"
    assert dev["ip"] == "10.20.0.21" and dev["netmask"] == "255.255.255.0"


def test_parse_dcp_with_vlan_tag():
    f = load("dcp_identify_response_plc.hex")
    tagged = f[:12] + bytes.fromhex("81000000") + f[12:]  # priority-tagged, VLAN 0
    assert dcp.parse_frame(tagged)["nameOfStation"] == "plc-line1"


def test_odd_length_block_is_padded():
    blk = dcp.build_block(dcp.OPT_DEVPROP, dcp.SUB_NAME, b"abc")  # 2 + 3 = 5 bytes body
    assert len(blk) == 4 + 5 + 1
    assert struct.unpack(">H", blk[2:4])[0] == 5      # length excludes the padding


def test_non_dcp_frame_ignored():
    assert dcp.parse_frame(load("arp_reply.hex")) is None


# ---------- ARP ----------

def test_arp_request_layout():
    f = arp.build_request(bytes.fromhex("020000000001"), "10.20.0.1", "10.20.0.21")
    assert f[:6] == b"\xff" * 6 and f[12:14] == b"\x08\x06"
    assert f[20:22] == b"\x00\x01"                     # opcode request
    assert f[38:42] == bytes([10, 20, 0, 21])          # target IP


def test_parse_real_arp_reply():
    ip, mac = arp.parse_reply(load("arp_reply.hex"))
    assert (ip, mac) == ("10.20.0.21", "02:00:00:20:00:21")
