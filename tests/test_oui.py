"""Tests for the OUI (organizationally unique identifier) vendor lookup."""
from networkchart.oui import lookup_vendor


def test_apple_oui():
    assert lookup_vendor("80:a9:97:47:7d:e5") == "Apple"


def test_apple_uppercase():
    assert lookup_vendor("80:A9:97:47:7D:E5") == "Apple"


def test_apple_no_separators():
    assert lookup_vendor("80a99747 7de5") == "Apple"


def test_unknown_oui_returns_none():
    assert lookup_vendor("ff:ff:ff:ff:ff:ff") is None


def test_locally_administered_returns_none():
    # bit 1 of first octet (0x02) marks a locally-administered MAC
    assert lookup_vendor("06:11:22:33:44:55") is None
    assert lookup_vendor("aa:bb:cc:dd:ee:ff") is None


def test_invalid_input_returns_none():
    assert lookup_vendor("") is None
    assert lookup_vendor("not-a-mac") is None
    assert lookup_vendor(None) is None  # type: ignore[arg-type]


def test_known_cisco():
    # Cisco has several OUIs; one well-known one
    assert lookup_vendor("00:00:0c:11:22:33") == "Cisco"


def test_known_vmware():
    assert lookup_vendor("00:50:56:01:02:03") == "VMware"
