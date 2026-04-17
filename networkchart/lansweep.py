"""Active LAN sweep: ARP scan + mDNS service discovery.

Used by the dashboard's 'Sweep' button to populate the host list quickly
without waiting for passive observation. Requires the same privileges as
packet capture (raw sockets).
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Iterator, Optional

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.l2 import ARP, Ether
from scapy.sendrecv import srp

from networkchart.hosts import HostObservation, HostStore

log = logging.getLogger(__name__)


@dataclass
class SweepResult:
    arp_replies: list[dict] = field(default_factory=list)
    mdns_names: list[dict] = field(default_factory=list)
    duration_sec: float = 0.0
    target_count: int = 0


def iter_subnet_hosts(cidr: str, max_hosts: int = 1024) -> Iterator[str]:
    """Yield each addressable host IP inside the given CIDR (excluding network/broadcast)."""
    network = ipaddress.ip_network(cidr, strict=False)
    yielded = 0
    for host in network.hosts():
        if yielded >= max_hosts:
            return
        yield str(host)
        yielded += 1


def detect_local_subnet(interface: str) -> Optional[str]:
    """Find the IPv4 CIDR for the named interface, or None."""
    import psutil  # local import keeps the test module light

    addrs = psutil.net_if_addrs().get(interface, [])
    for addr in addrs:
        if addr.family == socket.AF_INET and addr.netmask and addr.address:
            net = ipaddress.IPv4Network(f"{addr.address}/{addr.netmask}", strict=False)
            return str(net)
    return None


def arp_scan(interface: str, cidr: str, timeout: float = 2.0, max_hosts: int = 256) -> list[dict]:
    """Send ARP requests to every host in the CIDR and collect replies."""
    targets = list(iter_subnet_hosts(cidr, max_hosts=max_hosts))
    if not targets:
        return []
    request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=targets)
    try:
        answered, _ = srp(request, iface=interface, timeout=timeout, verbose=False)
    except Exception:
        log.exception("ARP scan failed")
        return []
    return [
        {"ip": rcv[ARP].psrc, "mac": rcv[ARP].hwsrc.lower()}
        for _, rcv in answered
    ]


def mdns_query(interface: str, timeout: float = 1.5) -> list[dict]:
    """Broadcast an mDNS PTR query for _services._dns-sd._udp.local and collect responders."""
    from scapy.layers.inet import IP, UDP
    from scapy.sendrecv import sr

    pkt = (
        IP(dst="224.0.0.251")
        / UDP(sport=5353, dport=5353)
        / DNS(rd=0, qd=DNSQR(qname="_services._dns-sd._udp.local", qtype="PTR"))
    )
    try:
        answered, _ = sr(pkt, iface=interface, timeout=timeout, verbose=False, multi=True)
    except Exception:
        log.exception("mDNS query failed")
        return []
    out: list[dict] = []
    for _, response in answered:
        try:
            src_ip = response[IP].src
            dns = response[DNS]
            if dns.an is None:
                continue
            answers = dns.an if isinstance(dns.an, list) else [dns.an]
            for ans in answers:
                rdata = getattr(ans, "rdata", None)
                if isinstance(rdata, bytes):
                    rdata = rdata.decode("ascii", errors="ignore")
                if rdata:
                    name = rdata.rstrip(".")
                    out.append({"ip": src_ip, "name": name})
                    break
        except Exception:
            continue
    return out


def run_sweep(interface: str, cidr: Optional[str] = None) -> SweepResult:
    """Synchronously run an ARP + mDNS sweep on `interface`.

    If cidr is not given, it's auto-detected from the interface's address.
    """
    started = time.time()
    if cidr is None:
        cidr = detect_local_subnet(interface)
    if cidr is None:
        return SweepResult(duration_sec=time.time() - started)
    arp = arp_scan(interface, cidr)
    mdns = mdns_query(interface)
    return SweepResult(
        arp_replies=arp,
        mdns_names=mdns,
        duration_sec=time.time() - started,
        target_count=len(list(iter_subnet_hosts(cidr, max_hosts=256))),
    )


def merge_sweep_into_hoststore(result: SweepResult, store: HostStore, timestamp: float) -> None:
    """Fold ARP/mDNS results into the HostStore as observations."""
    for entry in result.arp_replies:
        store.observe(HostObservation(
            ip=entry["ip"],
            timestamp=timestamp,
            bytes_seen=0,
            direction="src",
            mac=entry.get("mac"),
        ))
    for entry in result.mdns_names:
        store.observe(HostObservation(
            ip=entry["ip"],
            timestamp=timestamp,
            bytes_seen=0,
            direction="src",
            mdns_name=entry.get("name"),
        ))
