"""Tests for the interface listing module."""
from networkchart.interfaces import (
    Interface,
    list_interfaces,
    parse_networksetup_output,
    pick_default_interface,
)


SAMPLE_NETWORKSETUP = """\
Hardware Port: Ethernet Adapter (en4)
Device: en4
Ethernet Address: c2:77:72:8b:21:6b

Hardware Port: Wi-Fi
Device: en0
Ethernet Address: 80:a9:97:47:7d:e5

Hardware Port: Thunderbolt Bridge
Device: bridge0
Ethernet Address: 36:9a:2a:bb:66:40

VLAN Configurations
===================
"""


class TestParseNetworksetup:
    def test_extracts_wifi_device(self):
        ports = parse_networksetup_output(SAMPLE_NETWORKSETUP)
        assert ports["en0"] == "Wi-Fi"

    def test_extracts_ethernet(self):
        ports = parse_networksetup_output(SAMPLE_NETWORKSETUP)
        assert ports["en4"] == "Ethernet Adapter (en4)"

    def test_extracts_thunderbolt_bridge(self):
        ports = parse_networksetup_output(SAMPLE_NETWORKSETUP)
        assert ports["bridge0"] == "Thunderbolt Bridge"

    def test_ignores_trailing_sections(self):
        ports = parse_networksetup_output(SAMPLE_NETWORKSETUP)
        assert "VLAN" not in ports


class TestPickDefault:
    def test_prefers_wireless_with_ip(self):
        ifaces = [
            Interface(name="en4", description="Eth", kind="wired", is_up=True, ipv4="10.0.0.5"),
            Interface(name="en0", description="Wi-Fi", kind="wireless", is_up=True, ipv4="10.0.0.7"),
            Interface(name="lo0", description="Loopback", kind="loopback", is_up=True, ipv4="127.0.0.1"),
        ]
        assert pick_default_interface(ifaces) == "en0"

    def test_falls_back_to_wired_when_no_wireless(self):
        ifaces = [
            Interface(name="en4", description="Eth", kind="wired", is_up=True, ipv4="10.0.0.5"),
            Interface(name="lo0", description="Loopback", kind="loopback", is_up=True, ipv4="127.0.0.1"),
        ]
        assert pick_default_interface(ifaces) == "en4"

    def test_skips_down_interfaces(self):
        ifaces = [
            Interface(name="en0", description="Wi-Fi", kind="wireless", is_up=False, ipv4=None),
            Interface(name="en4", description="Eth", kind="wired", is_up=True, ipv4="10.0.0.5"),
        ]
        assert pick_default_interface(ifaces) == "en4"

    def test_prefers_interface_with_ip_over_one_without(self):
        ifaces = [
            Interface(name="en1", description="Wi-Fi", kind="wireless", is_up=True, ipv4=None),
            Interface(name="en0", description="Wi-Fi", kind="wireless", is_up=True, ipv4="10.0.0.7"),
        ]
        assert pick_default_interface(ifaces) == "en0"

    def test_returns_none_when_no_candidates(self):
        ifaces = [
            Interface(name="lo0", description="Loopback", kind="loopback", is_up=True, ipv4="127.0.0.1"),
        ]
        assert pick_default_interface(ifaces) is None


class TestListInterfaces:
    def test_returns_at_least_loopback(self):
        ifaces = list_interfaces()
        loopbacks = [i for i in ifaces if i.kind == "loopback"]
        assert loopbacks, f"no loopback interface found in {[i.name for i in ifaces]}"

    def test_loopback_is_marked(self):
        ifaces = list_interfaces()
        loopback = next((i for i in ifaces if i.name in ("lo", "lo0")), None)
        assert loopback is not None
        assert loopback.kind == "loopback"
