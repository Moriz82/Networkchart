"""Convert Scapy packets into PacketRecords for the StatsStore."""
from __future__ import annotations

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet

from networkchart.stats import PacketRecord


def packet_to_record(pkt: Packet, timestamp: float) -> PacketRecord:
    length = getattr(pkt, "wirelen", None) or len(pkt)

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        return PacketRecord(
            timestamp=timestamp,
            src_ip=arp.psrc,
            dst_ip=arp.pdst,
            proto="ARP",
            length=length,
        )

    ip_layer = None
    if pkt.haslayer(IP):
        ip_layer = pkt[IP]
    elif pkt.haslayer(IPv6):
        ip_layer = pkt[IPv6]

    if ip_layer is not None:
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            return PacketRecord(
                timestamp=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                proto="TCP",
                length=length,
                src_port=int(tcp.sport),
                dst_port=int(tcp.dport),
            )
        if pkt.haslayer(UDP):
            udp = pkt[UDP]
            return PacketRecord(
                timestamp=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                proto="UDP",
                length=length,
                src_port=int(udp.sport),
                dst_port=int(udp.dport),
            )
        if pkt.haslayer(ICMP):
            return PacketRecord(
                timestamp=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                proto="ICMP",
                length=length,
            )
        return PacketRecord(
            timestamp=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            proto="IP",
            length=length,
        )

    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        return PacketRecord(
            timestamp=timestamp,
            src_ip=eth.src,
            dst_ip=eth.dst,
            proto="OTHER",
            length=length,
        )

    return PacketRecord(
        timestamp=timestamp,
        src_ip="?",
        dst_ip="?",
        proto="OTHER",
        length=length,
    )
