"""Let Wireshark's own dissectors (tshark) check a capture of a scan.

If my packets were wrong, Wireshark would mark them as malformed or read
different values than my parser did. This is an independent check of the
encoder and parser code.

    python tools/check_capture.py docs/lab_scan.pcap docs/lab_inventory.json
"""
import json
import subprocess
import sys


def tshark(pcap, *args):
    # feed the file on stdin: on Ubuntu, tshark's AppArmor profile can refuse to open paths itself
    with open(pcap, "rb") as f:
        r = subprocess.run(["tshark", "-r", "-", *args], stdin=f, capture_output=True)
    r.stdout, r.stderr = r.stdout.decode(), r.stderr.decode()
    if r.returncode:
        raise SystemExit(f"tshark {' '.join(args)} failed: {r.stderr.strip()}")
    return r.stdout


def main(pcap, inventory_json):
    with open(inventory_json) as f:
        inv = json.load(f)
    problems = []

    malformed = tshark(pcap, "-Y", "_ws.malformed").strip()
    if malformed:
        problems.append("malformed packets:\n" + malformed)
    # expert info with severity "error" (0x800000); tshark versions print it as text or number
    sev = tshark(pcap, "-Y", "_ws.expert", "-T", "fields", "-e", "_ws.expert.severity").replace(",", " ").split()
    errors = [v for v in sev if v.lower() in ("error", "8388608", "0x00800000")]
    if errors:
        problems.append(f"{len(errors)} expert-info errors")

    counts = {}
    for proto in ("arp", "snmp", "modbus", "opcua", "pn_dcp"):
        counts[proto] = len(tshark(pcap, "-Y", proto).splitlines())
        if counts[proto] == 0:
            problems.append(f"no {proto} packets in capture")

    # PROFINET: names and IDs as Wireshark reads them vs. what netscan reported
    ws = set()
    for line in tshark(pcap, "-Y", "pn_dcp.suboption_device_nameofstation", "-T", "fields",
                       "-e", "pn_dcp.suboption_device_nameofstation", "-e", "pn_dcp.suboption_vendor_id",
                       "-e", "pn_dcp.suboption_device_id").splitlines():
        name, vid, did = line.split("\t")
        ws.add((name, int(vid, 16), int(did, 16)))
    mine = {(r["name"], int(r["profinet_id"].split()[1].rstrip(","), 16), int(r["profinet_id"].split()[3], 16))
            for r in inv if r.get("profinet_id")}
    if ws != mine:
        problems.append(f"PROFINET mismatch: wireshark {sorted(ws)} vs netscan {sorted(mine)}")

    # Modbus device identification strings
    ws_mb = {}
    for line in tshark(pcap, "-Y", "modbus.func_code == 43 && modbus.object_str_value", "-T", "fields",
                       "-e", "ip.src", "-e", "modbus.object_str_value").splitlines():
        ip, vals = line.split("\t")
        ws_mb[ip] = vals.split(",")
    for r in inv:
        if r["ip"] in ws_mb and r["sources"].get("article") == "Modbus" and r["article"] not in ws_mb[r["ip"]]:
            problems.append(f"Modbus product code for {r['ip']} differs from Wireshark: {ws_mb[r['ip']]}")

    print("packets decoded by Wireshark:", ", ".join(f"{k} {v}" for k, v in counts.items()))
    print(f"PROFINET devices (Wireshark = netscan): {len(ws)}")
    print(f"Modbus identities checked: {len(ws_mb)}")
    if problems:
        print("\nPROBLEMS:\n" + "\n".join(problems))
        return 1
    print("OK: no malformed packets, values match")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:3]))
