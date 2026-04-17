"""Tests for StatsStore - rolling-window aggregation of packet records."""
import threading

import pytest

from networkchart.stats import PacketRecord, StatsStore


def make_packet(
    timestamp: float,
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
    proto: str = "TCP",
    length: int = 100,
    src_port: int | None = None,
    dst_port: int | None = None,
) -> PacketRecord:
    return PacketRecord(
        timestamp=timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        proto=proto,
        length=length,
        src_port=src_port,
        dst_port=dst_port,
    )


class TestEmptySnapshot:
    def test_empty_store_has_zero_totals(self):
        store = StatsStore(window_seconds=60)
        snap = store.snapshot(now=100.0)
        assert snap["totals"]["bytes"] == 0
        assert snap["totals"]["packets"] == 0

    def test_empty_store_has_empty_lists(self):
        store = StatsStore(window_seconds=60)
        snap = store.snapshot(now=100.0)
        assert snap["talkers"] == []
        assert snap["destinations"] == []
        assert snap["protocols"] == []
        assert snap["services"] == []

    def test_empty_throughput_is_full_window_of_zeros(self):
        store = StatsStore(window_seconds=5)
        snap = store.snapshot(now=100.0)
        points = snap["throughput"]["points"]
        assert len(points) == 5
        assert [p["t"] for p in points] == [96, 97, 98, 99, 100]
        for p in points:
            assert p["bytes"] == 0 and p["packets"] == 0

    def test_snapshot_includes_window_seconds(self):
        store = StatsStore(window_seconds=42)
        snap = store.snapshot(now=100.0)
        assert snap["window_seconds"] == 42


class TestSinglePacket:
    def test_single_packet_totals(self):
        store = StatsStore(window_seconds=60)
        store.record(make_packet(timestamp=100.0, length=1500))
        snap = store.snapshot(now=100.5)
        assert snap["totals"]["bytes"] == 1500
        assert snap["totals"]["packets"] == 1

    def test_single_packet_appears_in_talkers(self):
        store = StatsStore(window_seconds=60)
        store.record(make_packet(timestamp=100.0, src_ip="1.2.3.4", length=500))
        snap = store.snapshot(now=100.5)
        assert snap["talkers"][0]["ip"] == "1.2.3.4"
        assert snap["talkers"][0]["bytes"] == 500
        assert snap["talkers"][0]["packets"] == 1

    def test_single_packet_appears_in_destinations(self):
        store = StatsStore(window_seconds=60)
        store.record(make_packet(timestamp=100.0, dst_ip="5.6.7.8", length=200))
        snap = store.snapshot(now=100.5)
        assert snap["destinations"][0]["ip"] == "5.6.7.8"
        assert snap["destinations"][0]["bytes"] == 200

    def test_single_packet_appears_in_protocols(self):
        store = StatsStore(window_seconds=60)
        store.record(make_packet(timestamp=100.0, proto="UDP", length=80))
        snap = store.snapshot(now=100.5)
        assert snap["protocols"][0]["name"] == "UDP"
        assert snap["protocols"][0]["bytes"] == 80
        assert snap["protocols"][0]["packets"] == 1

    def test_single_packet_appears_in_throughput_bucket(self):
        store = StatsStore(window_seconds=10)
        store.record(make_packet(timestamp=100.0, length=300))
        snap = store.snapshot(now=100.5)
        bucket_100 = next(p for p in snap["throughput"]["points"] if p["t"] == 100)
        assert bucket_100["bytes"] == 300
        assert bucket_100["packets"] == 1


class TestAggregation:
    def test_two_packets_same_source_aggregate(self):
        store = StatsStore(window_seconds=60)
        store.record(make_packet(timestamp=100.0, src_ip="1.1.1.1", length=100))
        store.record(make_packet(timestamp=100.0, src_ip="1.1.1.1", length=200))
        snap = store.snapshot(now=100.5)
        talker = next(t for t in snap["talkers"] if t["ip"] == "1.1.1.1")
        assert talker["bytes"] == 300
        assert talker["packets"] == 2

    def test_top_talkers_ordered_by_bytes_desc(self):
        store = StatsStore(window_seconds=60)
        store.record(make_packet(timestamp=100.0, src_ip="1.1.1.1", length=100))
        store.record(make_packet(timestamp=100.0, src_ip="2.2.2.2", length=500))
        store.record(make_packet(timestamp=100.0, src_ip="3.3.3.3", length=300))
        snap = store.snapshot(now=100.5)
        ips = [t["ip"] for t in snap["talkers"]]
        assert ips == ["2.2.2.2", "3.3.3.3", "1.1.1.1"]

    def test_top_destinations_ordered_by_bytes_desc(self):
        store = StatsStore(window_seconds=60)
        store.record(make_packet(timestamp=100.0, dst_ip="a", length=10))
        store.record(make_packet(timestamp=100.0, dst_ip="b", length=20))
        store.record(make_packet(timestamp=100.0, dst_ip="c", length=15))
        snap = store.snapshot(now=100.5)
        ips = [d["ip"] for d in snap["destinations"]]
        assert ips == ["b", "c", "a"]

    def test_top_talkers_limited_to_top_n(self):
        store = StatsStore(window_seconds=60)
        for i in range(20):
            store.record(make_packet(timestamp=100.0, src_ip=f"10.0.0.{i}", length=i + 1))
        snap = store.snapshot(now=100.5, top_n=5)
        assert len(snap["talkers"]) == 5
        assert snap["talkers"][0]["ip"] == "10.0.0.19"

    def test_protocol_aggregation(self):
        store = StatsStore(window_seconds=60)
        store.record(make_packet(timestamp=100.0, proto="TCP", length=100))
        store.record(make_packet(timestamp=100.0, proto="TCP", length=200))
        store.record(make_packet(timestamp=100.0, proto="UDP", length=50))
        snap = store.snapshot(now=100.5)
        protos = {p["name"]: p for p in snap["protocols"]}
        assert protos["TCP"]["bytes"] == 300
        assert protos["TCP"]["packets"] == 2
        assert protos["UDP"]["bytes"] == 50
        assert protos["UDP"]["packets"] == 1


class TestThroughputBuckets:
    def test_packets_split_across_seconds(self):
        store = StatsStore(window_seconds=10)
        store.record(make_packet(timestamp=98.0, length=100))
        store.record(make_packet(timestamp=99.0, length=200))
        store.record(make_packet(timestamp=100.0, length=300))
        snap = store.snapshot(now=100.5)
        points = {p["t"]: p for p in snap["throughput"]["points"]}
        assert points[98]["bytes"] == 100
        assert points[99]["bytes"] == 200
        assert points[100]["bytes"] == 300


class TestWindowExpiration:
    def test_packets_older_than_window_evicted(self):
        store = StatsStore(window_seconds=5)
        store.record(make_packet(timestamp=100.0, length=999))
        snap_inside = store.snapshot(now=104.0)
        assert snap_inside["totals"]["bytes"] == 999
        snap_outside = store.snapshot(now=110.0)
        assert snap_outside["totals"]["bytes"] == 0
        assert snap_outside["totals"]["packets"] == 0
        assert snap_outside["talkers"] == []

    def test_partial_eviction_keeps_recent(self):
        store = StatsStore(window_seconds=5)
        store.record(make_packet(timestamp=100.0, length=100))
        store.record(make_packet(timestamp=104.0, length=200))
        snap = store.snapshot(now=104.5)
        assert snap["totals"]["bytes"] == 300
        snap = store.snapshot(now=105.5)
        assert snap["totals"]["bytes"] == 200


class TestServices:
    def test_known_destination_port_resolved_to_service(self):
        store = StatsStore(window_seconds=60)
        store.record(
            make_packet(
                timestamp=100.0,
                proto="TCP",
                dst_port=443,
                length=1000,
            )
        )
        snap = store.snapshot(now=100.5)
        names = [s["name"] for s in snap["services"]]
        assert "HTTPS" in names

    def test_unknown_port_uses_proto_port_label(self):
        store = StatsStore(window_seconds=60)
        store.record(
            make_packet(
                timestamp=100.0,
                proto="TCP",
                dst_port=54321,
                length=100,
            )
        )
        snap = store.snapshot(now=100.5)
        names = [s["name"] for s in snap["services"]]
        assert "TCP/54321" in names


class TestHostFilter:
    """Filtering returns totals+throughput scoped to one IP. Top-peer
    breakdowns come from HostStore (lifetime), not StatsStore."""

    def test_snapshot_filtered_to_host_returns_only_its_totals(self):
        store = StatsStore(window_seconds=60)
        store.record(make_packet(timestamp=100.0, src_ip="10.0.0.5", dst_ip="1.1.1.1", length=200))
        store.record(make_packet(timestamp=100.0, src_ip="10.0.0.5", dst_ip="2.2.2.2", length=300))
        store.record(make_packet(timestamp=100.0, src_ip="9.9.9.9", dst_ip="8.8.8.8", length=900))
        snap = store.snapshot(now=100.5, host_filter="10.0.0.5")
        assert snap["totals"]["bytes"] == 500
        assert snap["totals"]["packets"] == 2

    def test_filter_includes_packets_where_host_is_destination(self):
        store = StatsStore(window_seconds=60)
        store.record(make_packet(timestamp=100.0, src_ip="1.1.1.1", dst_ip="10.0.0.5", length=400))
        store.record(make_packet(timestamp=100.0, src_ip="9.9.9.9", dst_ip="8.8.8.8", length=900))
        snap = store.snapshot(now=100.5, host_filter="10.0.0.5")
        assert snap["totals"]["bytes"] == 400
        assert snap["totals"]["packets"] == 1

    def test_filter_throughput_excludes_other_hosts(self):
        store = StatsStore(window_seconds=10)
        store.record(make_packet(timestamp=100.0, src_ip="10.0.0.5", dst_ip="1.1.1.1", length=200))
        store.record(make_packet(timestamp=100.0, src_ip="9.9.9.9", dst_ip="8.8.8.8", length=900))
        snap = store.snapshot(now=100.5, host_filter="10.0.0.5")
        bucket = next(p for p in snap["throughput"]["points"] if p["t"] == 100)
        assert bucket["bytes"] == 200
        assert bucket["packets"] == 1

    def test_filter_unknown_ip_returns_zero(self):
        store = StatsStore(window_seconds=60)
        store.record(make_packet(timestamp=100.0, src_ip="1.1.1.1", dst_ip="2.2.2.2", length=100))
        snap = store.snapshot(now=100.5, host_filter="10.0.0.99")
        assert snap["totals"]["bytes"] == 0
        assert snap["totals"]["packets"] == 0


class TestThreadSafety:
    def test_concurrent_writers_and_reader(self):
        store = StatsStore(window_seconds=60)
        stop = threading.Event()
        errors: list[Exception] = []

        def writer(start_time: float):
            try:
                t = start_time
                while not stop.is_set():
                    store.record(make_packet(timestamp=t, length=10))
                    t += 0.001
            except Exception as e:
                errors.append(e)

        def reader():
            try:
                while not stop.is_set():
                    store.snapshot(now=200.0)
            except Exception as e:
                errors.append(e)

        threads = [
            threading.Thread(target=writer, args=(100.0,)),
            threading.Thread(target=writer, args=(150.0,)),
            threading.Thread(target=reader),
        ]
        for t in threads:
            t.start()
        threading.Event().wait(0.2)
        stop.set()
        for t in threads:
            t.join(timeout=2)
        assert errors == []
        snap = store.snapshot(now=200.0)
        assert snap["totals"]["packets"] > 0
