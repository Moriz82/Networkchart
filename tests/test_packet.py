"""Tests for converting Scapy packet objects into PacketRecords."""
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from networkchart.packet import packet_to_record


class TestIPv4:
    def test_tcp_packet_extracts_ips_and_ports(self):
        pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=443) / (b"x" * 100)
        rec = packet_to_record(pkt, timestamp=1234.0)
        assert rec.timestamp == 1234.0
        assert rec.src_ip == "10.0.0.1"
        assert rec.dst_ip == "10.0.0.2"
        assert rec.proto == "TCP"
        assert rec.src_port == 12345
        assert rec.dst_port == 443
        assert rec.length == len(pkt)

    def test_udp_packet(self):
        pkt = IP(src="1.2.3.4", dst="5.6.7.8") / UDP(sport=53, dport=53) / b"q"
        rec = packet_to_record(pkt, timestamp=1.0)
        assert rec.proto == "UDP"
        assert rec.src_port == 53
        assert rec.dst_port == 53
        assert rec.src_ip == "1.2.3.4"
        assert rec.dst_ip == "5.6.7.8"

    def test_icmp_packet_has_no_ports(self):
        pkt = IP(src="10.0.0.1", dst="10.0.0.2") / ICMP()
        rec = packet_to_record(pkt, timestamp=2.0)
        assert rec.proto == "ICMP"
        assert rec.src_port is None
        assert rec.dst_port is None


class TestIPv6:
    def test_ipv6_tcp(self):
        pkt = IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=80, dport=443)
        rec = packet_to_record(pkt, timestamp=10.0)
        assert rec.src_ip == "2001:db8::1"
        assert rec.dst_ip == "2001:db8::2"
        assert rec.proto == "TCP"
        assert rec.dst_port == 443


class TestNonIp:
    def test_arp_packet(self):
        pkt = Ether() / ARP(psrc="10.0.0.1", pdst="10.0.0.2")
        rec = packet_to_record(pkt, timestamp=3.0)
        assert rec.proto == "ARP"
        assert rec.src_ip == "10.0.0.1"
        assert rec.dst_ip == "10.0.0.2"
        assert rec.src_port is None
        assert rec.dst_port is None

    def test_unknown_layer2_uses_ether_addresses(self):
        pkt = Ether(src="aa:bb:cc:dd:ee:ff", dst="11:22:33:44:55:66")
        rec = packet_to_record(pkt, timestamp=4.0)
        assert rec.proto == "OTHER"
        assert rec.src_ip == "aa:bb:cc:dd:ee:ff"
        assert rec.dst_ip == "11:22:33:44:55:66"


class TestEdgeCases:
    def test_length_uses_wirelen_when_available(self):
        pkt = IP(src="1.1.1.1", dst="2.2.2.2") / TCP() / (b"x" * 50)
        pkt.wirelen = 1500
        rec = packet_to_record(pkt, timestamp=1.0)
        assert rec.length == 1500

    def test_length_falls_back_to_built_length(self):
        pkt = IP(src="1.1.1.1", dst="2.2.2.2") / TCP() / (b"x" * 50)
        rec = packet_to_record(pkt, timestamp=1.0)
        assert rec.length == len(pkt)
