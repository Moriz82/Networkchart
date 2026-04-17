"""Extract HostObservations from a Scapy packet.

A single packet can yield 0-2 host observations: typically one for the
sender (src IP/MAC) and one for the receiver (dst IP/MAC). Special cases:
- ARP requests/replies emit observations keyed by the protocol-layer IPs
- mDNS responses with a Type-A answer surface a name hint for the sender
- DHCP requests with the hostname option attach the host's name
"""
from __future__ import annotations

from typing import Optional

from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet

from networkchart.hosts import HostObservation
from networkchart.services import resolve_service


def packet_to_observations(pkt: Packet, timestamp: float) -> list[HostObservation]:
    length = getattr(pkt, "wirelen", None) or len(pkt)
    src_mac, dst_mac = _extract_macs(pkt)

    # mDNS / DHCP name hints
    mdns_name = _extract_mdns_name(pkt)
    dhcp_hostname = _extract_dhcp_hostname(pkt)

    if pkt.haslayer(ARP):
        return _arp_observations(pkt, timestamp, length)

    ip_layer = None
    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
    elif pkt.haslayer(IPv6):
        ip_layer = pkt[IPv6]

    if ip_layer is None:
        return []

    proto, service = _proto_and_service(pkt)
    return [
        HostObservation(
            ip=ip_layer.src,
            timestamp=timestamp,
            bytes_seen=length,
            direction="src",
            mac=src_mac,
            mdns_name=mdns_name,
            hostname=dhcp_hostname,
            peer_ip=ip_layer.dst,
            proto=proto,
            service=service,
        ),
        HostObservation(
            ip=ip_layer.dst,
            timestamp=timestamp,
            bytes_seen=length,
            direction="dst",
            mac=dst_mac,
            peer_ip=ip_layer.src,
            proto=proto,
            service=service,
        ),
    ]


def _proto_and_service(pkt: Packet) -> tuple[Optional[str], Optional[str]]:
    if pkt.haslayer(TCP):
        return "TCP", resolve_service("TCP", int(pkt[TCP].dport))
    if pkt.haslayer(UDP):
        return "UDP", resolve_service("UDP", int(pkt[UDP].dport))
    if pkt.haslayer(ICMP):
        return "ICMP", None
    return None, None


def _extract_macs(pkt: Packet) -> tuple[Optional[str], Optional[str]]:
    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        return _normalize_mac(eth.src), _normalize_mac(eth.dst)
    return None, None


def _normalize_mac(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    return mac.lower()


def _arp_observations(pkt: Packet, timestamp: float, length: int) -> list[HostObservation]:
    arp = pkt[ARP]
    out: list[HostObservation] = []
    if arp.psrc and arp.psrc != "0.0.0.0":
        out.append(
            HostObservation(
                ip=arp.psrc,
                timestamp=timestamp,
                bytes_seen=length,
                direction="src",
                mac=_normalize_mac(arp.hwsrc),
            )
        )
    if arp.pdst and arp.pdst != "0.0.0.0":
        out.append(
            HostObservation(
                ip=arp.pdst,
                timestamp=timestamp,
                bytes_seen=length,
                direction="dst",
                mac=_normalize_mac(arp.hwdst) if arp.op == 2 else None,
            )
        )
    return out


def _extract_mdns_name(pkt: Packet) -> Optional[str]:
    if not pkt.haslayer(DNS):
        return None
    dns = pkt[DNS]
    if dns.qr != 1:
        return None
    if not pkt.haslayer(IP):
        return None
    if pkt[IP].dst != "224.0.0.251":
        return None
    answers = dns.an
    if answers is None:
        return None
    if not isinstance(answers, list):
        answers = [answers]
    for answer in answers:
        if isinstance(answer, DNSRR) and answer.type == 1:  # type A
            name = answer.rrname
            if isinstance(name, bytes):
                name = name.decode("ascii", errors="ignore")
            if name.endswith("."):
                name = name[:-1]
            return name
    return None


def _extract_dhcp_hostname(pkt: Packet) -> Optional[str]:
    if not pkt.haslayer(DHCP):
        return None
    options = pkt[DHCP].options
    if not isinstance(options, list):
        return None
    for opt in options:
        if isinstance(opt, tuple) and len(opt) == 2 and opt[0] == "hostname":
            value = opt[1]
            if isinstance(value, bytes):
                value = value.decode("ascii", errors="ignore")
            return str(value).rstrip("\x00")
    return None
