"""Tests for the host-observation extractor: turning packets into HostObservations."""
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether

from networkchart.observe import packet_to_observations


def make_eth(src_mac="aa:bb:cc:11:22:33", dst_mac="dd:ee:ff:44:55:66"):
    return Ether(src=src_mac, dst=dst_mac)


class TestIPv4Pair:
    def test_tcp_yields_two_observations(self):
        pkt = (
            make_eth("80:a9:97:11:22:33", "00:0c:29:aa:bb:cc")
            / IP(src="10.0.0.5", dst="10.0.0.10")
            / TCP(sport=12345, dport=443)
            / (b"x" * 100)
        )
        obs = packet_to_observations(pkt, timestamp=100.0)
        assert len(obs) == 2
        src = next(o for o in obs if o.direction == "src")
        dst = next(o for o in obs if o.direction == "dst")
        assert src.ip == "10.0.0.5"
        assert src.mac == "80:a9:97:11:22:33"
        assert dst.ip == "10.0.0.10"
        assert dst.mac == "00:0c:29:aa:bb:cc"
        assert src.timestamp == 100.0
        assert src.bytes_seen == len(pkt)


class TestArp:
    def test_arp_request_yields_sender_observation(self):
        pkt = make_eth() / ARP(
            op=1,  # who-has
            hwsrc="80:a9:97:11:22:33",
            psrc="10.0.0.5",
            pdst="10.0.0.1",
        )
        obs = packet_to_observations(pkt, timestamp=10.0)
        sender = next((o for o in obs if o.ip == "10.0.0.5"), None)
        assert sender is not None
        assert sender.mac == "80:a9:97:11:22:33"

    def test_arp_reply_yields_both_sides(self):
        pkt = make_eth() / ARP(
            op=2,  # is-at
            hwsrc="80:a9:97:11:22:33",
            psrc="10.0.0.5",
            hwdst="00:0c:29:aa:bb:cc",
            pdst="10.0.0.10",
        )
        obs = packet_to_observations(pkt, timestamp=10.0)
        ips = {o.ip for o in obs}
        assert "10.0.0.5" in ips
        assert "10.0.0.10" in ips


class TestMdns:
    def test_mdns_response_extracts_name(self):
        pkt = (
            make_eth()
            / IP(src="10.0.0.5", dst="224.0.0.251")
            / UDP(sport=5353, dport=5353)
            / DNS(
                qr=1,
                an=DNSRR(rrname="my-laptop.local", type="A", rdata="10.0.0.5", ttl=120),
            )
        )
        obs = packet_to_observations(pkt, timestamp=10.0)
        sender = next((o for o in obs if o.ip == "10.0.0.5"), None)
        assert sender is not None
        assert sender.mdns_name == "my-laptop.local"

    def test_non_mdns_packet_has_no_mdns_name(self):
        pkt = (
            make_eth()
            / IP(src="10.0.0.5", dst="10.0.0.10")
            / TCP(sport=1, dport=443)
        )
        obs = packet_to_observations(pkt, timestamp=10.0)
        for o in obs:
            assert o.mdns_name is None


class TestDhcp:
    def test_dhcp_request_with_hostname_option(self):
        pkt = (
            make_eth("00:0c:29:11:22:33", "ff:ff:ff:ff:ff:ff")
            / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67)
            / BOOTP(chaddr=b"\x00\x0c\x29\x11\x22\x33", ciaddr="10.0.0.5")
            / DHCP(options=[
                ("message-type", "request"),
                ("hostname", b"my-printer"),
                "end",
            ])
        )
        obs = packet_to_observations(pkt, timestamp=10.0)
        assert any(o.hostname == "my-printer" for o in obs)


class TestNonIpNonArp:
    def test_lldp_or_other_l2_yields_mac_only(self):
        pkt = make_eth("aa:bb:cc:11:22:33", "01:80:c2:00:00:0e")
        obs = packet_to_observations(pkt, timestamp=10.0)
        # No IPs to track - we should still get observations keyed by MAC,
        # or simply no observations. Either is acceptable; we just don't crash.
        for o in obs:
            assert isinstance(o.ip, str)
