"""Tests for the services module - friendly port -> service-name labels."""
from networkchart.services import resolve_service


def test_known_https_port():
    assert resolve_service("TCP", 443) == "HTTPS"


def test_known_dns_port_for_udp():
    assert resolve_service("UDP", 53) == "DNS"


def test_unknown_port_uses_proto_port_label():
    assert resolve_service("TCP", 12345) == "TCP/12345"


def test_no_port_returns_none():
    assert resolve_service("ICMP", None) is None


def test_known_ssh():
    assert resolve_service("TCP", 22) == "SSH"


def test_mdns_udp():
    assert resolve_service("UDP", 5353) == "mDNS"
