"""Tests for the active LAN sweep helpers (parsing/structure only)."""
from networkchart.lansweep import (
    SweepResult,
    iter_subnet_hosts,
    merge_sweep_into_hoststore,
)
from networkchart.hosts import HostStore


class TestSubnetIteration:
    def test_iterates_all_addressable_hosts(self):
        hosts = list(iter_subnet_hosts("192.168.1.0/30"))
        assert hosts == ["192.168.1.1", "192.168.1.2"]

    def test_skips_network_and_broadcast(self):
        hosts = list(iter_subnet_hosts("10.0.0.0/29"))
        assert "10.0.0.0" not in hosts
        assert "10.0.0.7" not in hosts
        assert hosts == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"]

    def test_caps_huge_subnet(self):
        # /16 has 65k hosts; we cap to keep ARP scan reasonable
        hosts = list(iter_subnet_hosts("10.0.0.0/16", max_hosts=256))
        assert len(hosts) == 256


class TestMergeIntoHostStore:
    def test_arp_results_create_host_entries(self):
        store = HostStore()
        result = SweepResult(
            arp_replies=[
                {"ip": "10.0.0.1", "mac": "80:a9:97:11:22:33"},
                {"ip": "10.0.0.5", "mac": "00:0c:29:aa:bb:cc"},
            ],
            mdns_names=[],
        )
        merge_sweep_into_hoststore(result, store, timestamp=100.0)
        snap = store.snapshot()
        assert {h["ip"] for h in snap} == {"10.0.0.1", "10.0.0.5"}
        h1 = store.get("10.0.0.1")
        assert h1["mac"] == "80:a9:97:11:22:33"
        assert h1["vendor"] == "Apple"

    def test_mdns_names_attached(self):
        store = HostStore()
        result = SweepResult(
            arp_replies=[{"ip": "10.0.0.5", "mac": "80:a9:97:11:22:33"}],
            mdns_names=[{"ip": "10.0.0.5", "name": "Living-Room-Sonos"}],
        )
        merge_sweep_into_hoststore(result, store, timestamp=100.0)
        h = store.get("10.0.0.5")
        assert h["mdns_name"] == "Living-Room-Sonos"

    def test_merge_into_existing_host(self):
        store = HostStore()
        from networkchart.hosts import HostObservation
        store.observe(HostObservation(
            ip="10.0.0.5", timestamp=50.0, bytes_seen=100, direction="src",
        ))
        result = SweepResult(
            arp_replies=[{"ip": "10.0.0.5", "mac": "80:a9:97:11:22:33"}],
            mdns_names=[],
        )
        merge_sweep_into_hoststore(result, store, timestamp=200.0)
        h = store.get("10.0.0.5")
        assert h["mac"] == "80:a9:97:11:22:33"
        assert h["bytes_sent"] == 100
        assert h["last_seen"] == 200.0
