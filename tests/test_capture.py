"""Tests for CaptureWorker - the sniffer-thread wrapper.

We don't open a real BPF here. Instead we inject a fake sniffer factory so we
can drive packets in synchronously and verify the worker hands them to the
StatsStore correctly. This keeps the test fast and runnable without root.
"""
from __future__ import annotations

import threading
import time

import pytest
from scapy.layers.inet import IP, TCP

from networkchart.capture import CaptureWorker
from networkchart.stats import StatsStore


class FakeSniffer:
    """Stand-in for scapy.AsyncSniffer that records start/stop and lets the test push packets."""

    instances: list["FakeSniffer"] = []

    def __init__(self, iface: str, prn, store, filter: str | None = None, **kwargs):
        self.iface = iface
        self.prn = prn
        self.filter = filter
        self.started = False
        self.stopped = False
        FakeSniffer.instances.append(self)

    def start(self):
        self.started = True

    def stop(self, join: bool = True):
        self.stopped = True

    def push(self, pkt):
        self.prn(pkt)


@pytest.fixture(autouse=True)
def reset_fake():
    FakeSniffer.instances.clear()
    yield
    FakeSniffer.instances.clear()


def test_starts_sniffer_with_interface_and_filter():
    store = StatsStore(window_seconds=60)
    worker = CaptureWorker(store=store, sniffer_factory=FakeSniffer)
    worker.start(interface="en0", bpf_filter="tcp port 443")
    assert FakeSniffer.instances[-1].iface == "en0"
    assert FakeSniffer.instances[-1].filter == "tcp port 443"
    assert FakeSniffer.instances[-1].started is True
    status = worker.status()
    assert status["running"] is True
    assert status["interface"] == "en0"
    assert status["filter"] == "tcp port 443"
    assert status["error"] is None
    assert status["monitor"] is False
    assert status["promisc"] is True


def test_pushed_packets_land_in_stats_store():
    store = StatsStore(window_seconds=60)
    worker = CaptureWorker(store=store, sniffer_factory=FakeSniffer)
    worker.start(interface="en0", bpf_filter=None)
    pkt = IP(src="1.2.3.4", dst="5.6.7.8") / TCP(sport=10, dport=443) / (b"x" * 200)
    FakeSniffer.instances[-1].push(pkt)
    snap = store.snapshot(now=time.time())
    assert snap["totals"]["packets"] == 1
    assert any(t["ip"] == "1.2.3.4" for t in snap["talkers"])


def test_pushed_packets_land_in_host_store():
    from scapy.layers.l2 import Ether

    from networkchart.hosts import HostStore

    stats = StatsStore(window_seconds=60)
    hosts = HostStore()
    worker = CaptureWorker(store=stats, hosts=hosts, sniffer_factory=FakeSniffer)
    worker.start(interface="en0", bpf_filter=None)
    pkt = (
        Ether(src="80:a9:97:11:22:33", dst="00:0c:29:aa:bb:cc")
        / IP(src="10.0.0.5", dst="10.0.0.10")
        / TCP(sport=10, dport=443)
        / (b"x" * 100)
    )
    FakeSniffer.instances[-1].push(pkt)
    src = hosts.get("10.0.0.5")
    dst = hosts.get("10.0.0.10")
    assert src is not None and src["mac"] == "80:a9:97:11:22:33" and src["vendor"] == "Apple"
    assert dst is not None and dst["mac"] == "00:0c:29:aa:bb:cc"


def test_pause_stops_sniffer():
    store = StatsStore(window_seconds=60)
    worker = CaptureWorker(store=store, sniffer_factory=FakeSniffer)
    worker.start(interface="en0", bpf_filter=None)
    worker.pause()
    assert FakeSniffer.instances[-1].stopped is True
    assert worker.status()["running"] is False


def test_reconfigure_stops_old_starts_new():
    store = StatsStore(window_seconds=60)
    worker = CaptureWorker(store=store, sniffer_factory=FakeSniffer)
    worker.start(interface="en0", bpf_filter=None)
    first = FakeSniffer.instances[-1]
    worker.reconfigure(interface="en1", bpf_filter="udp")
    assert first.stopped is True
    second = FakeSniffer.instances[-1]
    assert second is not first
    assert second.iface == "en1"
    assert second.filter == "udp"
    status = worker.status()
    assert status["running"] is True
    assert status["interface"] == "en1"
    assert status["filter"] == "udp"
    assert status["error"] is None


def test_start_failure_records_error():
    class BoomSniffer(FakeSniffer):
        def start(self):
            raise PermissionError("operation not permitted")

    store = StatsStore(window_seconds=60)
    worker = CaptureWorker(store=store, sniffer_factory=BoomSniffer)
    worker.start(interface="en0", bpf_filter=None)
    status = worker.status()
    assert status["running"] is False
    assert "operation not permitted" in (status["error"] or "")


def test_packet_handler_swallows_errors():
    store = StatsStore(window_seconds=60)
    worker = CaptureWorker(store=store, sniffer_factory=FakeSniffer)
    worker.start(interface="en0", bpf_filter=None)
    FakeSniffer.instances[-1].push(object())
    pkt = IP(src="9.9.9.9", dst="8.8.8.8") / TCP(sport=1, dport=443) / (b"x" * 10)
    FakeSniffer.instances[-1].push(pkt)
    snap = store.snapshot(now=time.time())
    assert snap["totals"]["packets"] == 1
