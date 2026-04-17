"""Tests for HostStore - per-host data accumulator."""
import threading

import pytest

from networkchart.hosts import HostObservation, HostStore


def obs(
    ip: str,
    mac: str | None = None,
    timestamp: float = 100.0,
    bytes_seen: int = 100,
    direction: str = "src",
    hostname: str | None = None,
    mdns_name: str | None = None,
) -> HostObservation:
    return HostObservation(
        ip=ip,
        mac=mac,
        timestamp=timestamp,
        bytes_seen=bytes_seen,
        direction=direction,
        hostname=hostname,
        mdns_name=mdns_name,
    )


class TestEmpty:
    def test_no_hosts(self):
        store = HostStore()
        assert store.snapshot() == []
        assert store.get("1.2.3.4") is None


class TestSingleHost:
    def test_records_first_host(self):
        store = HostStore()
        store.observe(obs(ip="10.0.0.5", mac="80:a9:97:11:22:33", timestamp=100.0, bytes_seen=200))
        snap = store.snapshot()
        assert len(snap) == 1
        h = snap[0]
        assert h["ip"] == "10.0.0.5"
        assert h["mac"] == "80:a9:97:11:22:33"
        assert h["vendor"] == "Apple"
        assert h["first_seen"] == 100.0
        assert h["last_seen"] == 100.0
        assert h["bytes_sent"] == 200
        assert h["bytes_received"] == 0
        assert h["packets_sent"] == 1
        assert h["packets_received"] == 0

    def test_subsequent_observation_updates_last_seen(self):
        store = HostStore()
        store.observe(obs(ip="10.0.0.5", timestamp=100.0))
        store.observe(obs(ip="10.0.0.5", timestamp=200.0))
        h = store.get("10.0.0.5")
        assert h["first_seen"] == 100.0
        assert h["last_seen"] == 200.0

    def test_src_and_dst_directions_track_separately(self):
        store = HostStore()
        store.observe(obs(ip="10.0.0.5", direction="src", bytes_seen=100))
        store.observe(obs(ip="10.0.0.5", direction="dst", bytes_seen=300))
        h = store.get("10.0.0.5")
        assert h["bytes_sent"] == 100
        assert h["bytes_received"] == 300
        assert h["packets_sent"] == 1
        assert h["packets_received"] == 1

    def test_unknown_vendor_field_is_none(self):
        store = HostStore()
        store.observe(obs(ip="10.0.0.5", mac="ff:ff:ff:11:22:33"))
        h = store.get("10.0.0.5")
        assert h["vendor"] is None

    def test_no_mac_no_vendor(self):
        store = HostStore()
        store.observe(obs(ip="10.0.0.5", mac=None))
        h = store.get("10.0.0.5")
        assert h["mac"] is None
        assert h["vendor"] is None


class TestMacLearning:
    def test_mac_learned_after_first_observation(self):
        store = HostStore()
        store.observe(obs(ip="10.0.0.5", mac=None, timestamp=100.0))
        store.observe(obs(ip="10.0.0.5", mac="80:a9:97:11:22:33", timestamp=101.0))
        h = store.get("10.0.0.5")
        assert h["mac"] == "80:a9:97:11:22:33"
        assert h["vendor"] == "Apple"

    def test_mac_doesnt_change_once_learned(self):
        store = HostStore()
        store.observe(obs(ip="10.0.0.5", mac="80:a9:97:11:22:33"))
        store.observe(obs(ip="10.0.0.5", mac="aa:bb:cc:dd:ee:ff"))
        h = store.get("10.0.0.5")
        assert h["mac"] == "80:a9:97:11:22:33"


class TestNameLearning:
    def test_hostname_learned(self):
        store = HostStore()
        store.observe(obs(ip="10.0.0.5", hostname="my-laptop.local"))
        h = store.get("10.0.0.5")
        assert h["hostname"] == "my-laptop.local"

    def test_mdns_name_learned(self):
        store = HostStore()
        store.observe(obs(ip="10.0.0.5", mdns_name="Living-Room-Sonos"))
        h = store.get("10.0.0.5")
        assert h["mdns_name"] == "Living-Room-Sonos"

    def test_existing_name_not_overwritten_with_none(self):
        store = HostStore()
        store.observe(obs(ip="10.0.0.5", hostname="laptop.local"))
        store.observe(obs(ip="10.0.0.5", hostname=None))
        h = store.get("10.0.0.5")
        assert h["hostname"] == "laptop.local"


class TestMultipleHosts:
    def test_multiple_hosts_listed(self):
        store = HostStore()
        store.observe(obs(ip="1.1.1.1", mac="80:a9:97:11:22:33"))
        store.observe(obs(ip="2.2.2.2", mac="00:0c:29:aa:bb:cc"))
        snap = store.snapshot()
        assert {h["ip"] for h in snap} == {"1.1.1.1", "2.2.2.2"}

    def test_snapshot_sorted_by_last_seen_desc(self):
        store = HostStore()
        store.observe(obs(ip="1.1.1.1", timestamp=100.0))
        store.observe(obs(ip="2.2.2.2", timestamp=200.0))
        store.observe(obs(ip="3.3.3.3", timestamp=150.0))
        snap = store.snapshot()
        assert [h["ip"] for h in snap] == ["2.2.2.2", "3.3.3.3", "1.1.1.1"]


class TestPeerBreakdown:
    def test_peer_breakdown_aggregates_by_other_side(self):
        store = HostStore()
        store.observe(
            HostObservation(ip="10.0.0.5", timestamp=100.0, bytes_seen=200, direction="src", peer_ip="1.1.1.1")
        )
        store.observe(
            HostObservation(ip="10.0.0.5", timestamp=100.0, bytes_seen=300, direction="src", peer_ip="2.2.2.2")
        )
        store.observe(
            HostObservation(ip="10.0.0.5", timestamp=100.0, bytes_seen=100, direction="src", peer_ip="1.1.1.1")
        )
        details = store.get_detailed("10.0.0.5")
        peers = {p["ip"]: p for p in details["top_peers"]}
        assert peers["1.1.1.1"]["bytes"] == 300
        assert peers["1.1.1.1"]["packets"] == 2
        assert peers["2.2.2.2"]["bytes"] == 300

    def test_proto_breakdown(self):
        store = HostStore()
        store.observe(
            HostObservation(ip="10.0.0.5", timestamp=100.0, bytes_seen=100, direction="src", proto="TCP")
        )
        store.observe(
            HostObservation(ip="10.0.0.5", timestamp=100.0, bytes_seen=300, direction="src", proto="UDP")
        )
        store.observe(
            HostObservation(ip="10.0.0.5", timestamp=100.0, bytes_seen=200, direction="src", proto="TCP")
        )
        details = store.get_detailed("10.0.0.5")
        protos = {p["name"]: p for p in details["top_protocols"]}
        assert protos["TCP"]["bytes"] == 300
        assert protos["UDP"]["bytes"] == 300

    def test_service_breakdown(self):
        store = HostStore()
        store.observe(
            HostObservation(ip="10.0.0.5", timestamp=100.0, bytes_seen=400, direction="src", service="HTTPS")
        )
        details = store.get_detailed("10.0.0.5")
        services = {s["name"]: s for s in details["top_services"]}
        assert services["HTTPS"]["bytes"] == 400

    def test_get_detailed_unknown_returns_none(self):
        store = HostStore()
        assert store.get_detailed("10.99.99.99") is None


class TestThreadSafety:
    def test_concurrent_observers(self):
        store = HostStore()
        stop = threading.Event()
        errors: list[Exception] = []

        def writer(prefix: int):
            try:
                t = 100.0
                while not stop.is_set():
                    store.observe(obs(ip=f"10.0.{prefix}.1", timestamp=t))
                    t += 0.001
            except Exception as e:
                errors.append(e)

        def reader():
            try:
                while not stop.is_set():
                    store.snapshot()
            except Exception as e:
                errors.append(e)

        threads = [
            threading.Thread(target=writer, args=(1,)),
            threading.Thread(target=writer, args=(2,)),
            threading.Thread(target=reader),
        ]
        for t in threads:
            t.start()
        threading.Event().wait(0.2)
        stop.set()
        for t in threads:
            t.join(timeout=2)
        assert errors == []
        assert len(store.snapshot()) == 2
