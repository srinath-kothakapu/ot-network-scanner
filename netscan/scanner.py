"""Run the whole scan: find hosts, ask each one, merge the answers."""
import asyncio
import ipaddress
import os

from . import modbus, opcua_probe, snmp
from .inventory import PORT_HINTS, merge

DEFAULT_PORTS = sorted(PORT_HINTS)


async def _tcp_open(host, port, timeout):
    try:
        _, w = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
        w.close()
        return port
    except (OSError, asyncio.TimeoutError):
        return None


async def probe_host(ip, community="public", unit=1, timeout=1.0, ports=DEFAULT_PORTS):
    ports_task = asyncio.gather(*(_tcp_open(ip, p, timeout) for p in ports))
    s, m, o, open_ports = await asyncio.gather(
        snmp.probe(ip, community, timeout),
        modbus.probe(ip, unit=unit, timeout=timeout * 1.5),
        opcua_probe.probe(ip, timeout=timeout * 2),
        ports_task,
    )
    return {"snmp": s, "modbus": m, "opcua": o, "open_ports": [p for p in open_ports if p]}


async def scan(network, ifname=None, community="public", unit=1, timeout=1.0,
               concurrency=32, log=print):
    net = ipaddress.ip_network(network, strict=False)
    arp_hosts, dcp_devs = {}, []
    if ifname:
        if os.geteuid() != 0:
            raise PermissionError("ARP and PROFINET DCP need raw sockets: run as root or give --no-l2")
        from . import arp, dcp
        log(f"ARP sweep of {net} on {ifname} ...")
        arp_hosts = await asyncio.to_thread(arp.sweep, ifname, str(net))
        log(f"  {len(arp_hosts)} hosts answered ARP")
        log("PROFINET DCP Identify All ...")
        dcp_devs = await asyncio.to_thread(dcp.identify_all, ifname)
        log(f"  {len(dcp_devs)} PROFINET devices answered")
        targets = sorted(arp_hosts, key=ipaddress.ip_address)
    else:
        if net.num_addresses > 1024:
            raise ValueError("without ARP I probe every address; limit is /22")
        targets = [str(h) for h in net.hosts()]

    sem = asyncio.Semaphore(concurrency)

    async def one(ip):
        async with sem:
            return ip, await probe_host(ip, community, unit, timeout)

    log(f"Probing {len(targets)} hosts (SNMP, Modbus TCP, OPC UA, TCP ports) ...")
    results = dict(await asyncio.gather(*(one(ip) for ip in targets)))

    dcp_by_mac = {d["mac"]: d for d in dcp_devs}
    dcp_by_ip = {d.get("ip"): d for d in dcp_devs if d.get("ip")}
    records, used_dcp = [], set()
    for ip in targets:
        r = results[ip]
        mac = arp_hosts.get(ip)
        d = dcp_by_mac.get(mac) or dcp_by_ip.get(ip)
        if d:
            used_dcp.add(d["mac"])
        anything = r["snmp"] or r["modbus"] or r["opcua"] or r["open_ports"] or d or mac
        if anything:
            records.append(merge(ip, mac, r["snmp"], r["modbus"], r["opcua"], d, r["open_ports"]))
    # PROFINET devices without a reachable IP (not set, or in another subnet)
    for d in dcp_devs:
        if d["mac"] not in used_dcp:
            rec = merge(None, d["mac"], dcp=d)
            if not d.get("ip") or d.get("ip") == "0.0.0.0":
                rec["gaps"].insert(0, "PROFINET device has no IP address set")
            elif ipaddress.ip_address(d["ip"]) not in net:
                rec["gaps"].insert(0, f"PROFINET device has IP {d['ip']} outside the scanned subnet")
            records.append(rec)
    return records
