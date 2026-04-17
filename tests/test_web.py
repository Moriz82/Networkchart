"""Tests for the FastAPI web layer."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from networkchart.capture import CaptureWorker
from networkchart.hosts import HostObservation, HostStore
from networkchart.insights import InsightsStore
from networkchart.stats import PacketRecord, StatsStore
from networkchart.web import build_app


class FakeFactory:
    def __init__(self):
        self.calls: list[dict] = []

    def __call__(self, *, iface, prn, store, filter, **kwargs):
        self.calls.append({"iface": iface, "filter": filter, **kwargs})
        return _NoopSniffer()


class _NoopSniffer:
    def start(self):
        pass

    def stop(self, join: bool = True):
        pass


@pytest.fixture
def app_with_fakes():
    store = StatsStore(window_seconds=60)
    hosts = HostStore()
    insights = InsightsStore()
    factory = FakeFactory()
    worker = CaptureWorker(store=store, hosts=hosts, sniffer_factory=factory)
    app = build_app(
        store=store,
        worker=worker,
        hosts=hosts,
        insights=insights,
        default_interface="en0",
    )
    return app, store, worker, factory, hosts, insights


def test_root_serves_html(app_with_fakes):
    app, *_ = app_with_fakes
    client = TestClient(app)
    resp = client.get("/")
    assert resp.status_code == 200
    assert "Networkchart" in resp.text


def test_interfaces_endpoint_lists_interfaces(app_with_fakes):
    app, *_ = app_with_fakes
    client = TestClient(app)
    resp = client.get("/api/interfaces")
    assert resp.status_code == 200
    body = resp.json()
    assert "interfaces" in body
    assert "default" in body
    assert isinstance(body["interfaces"], list)
    assert body["default"] == "en0"


def test_snapshot_endpoint_returns_stats_shape(app_with_fakes):
    app, store, *_ = app_with_fakes
    store.record(
        PacketRecord(
            timestamp=100.0,
            src_ip="1.2.3.4",
            dst_ip="5.6.7.8",
            proto="TCP",
            length=200,
            dst_port=443,
        )
    )
    client = TestClient(app)
    resp = client.get("/api/snapshot")
    assert resp.status_code == 200
    body = resp.json()
    assert "throughput" in body
    assert "talkers" in body
    assert "destinations" in body
    assert "protocols" in body
    assert "services" in body
    assert "totals" in body
    assert "status" in body


def test_control_start_starts_capture(app_with_fakes):
    app, _, worker, factory, *_ = app_with_fakes
    client = TestClient(app)
    resp = client.post(
        "/api/control",
        json={"action": "start", "interface": "en1", "filter": "tcp"},
    )
    assert resp.status_code == 200
    assert resp.json()["status"]["running"] is True
    last = factory.calls[-1]
    assert last["iface"] == "en1"
    assert last["filter"] == "tcp"


def test_control_pause_stops_capture(app_with_fakes):
    app, _, worker, *_ = app_with_fakes
    client = TestClient(app)
    client.post("/api/control", json={"action": "start", "interface": "en0", "filter": None})
    resp = client.post("/api/control", json={"action": "pause"})
    assert resp.status_code == 200
    assert resp.json()["status"]["running"] is False


def test_control_rejects_unknown_action(app_with_fakes):
    app, *_ = app_with_fakes
    client = TestClient(app)
    resp = client.post("/api/control", json={"action": "explode"})
    assert resp.status_code == 400


def test_websocket_streams_snapshot(app_with_fakes):
    app, store, *_ = app_with_fakes
    store.record(
        PacketRecord(
            timestamp=999999.0,
            src_ip="1.1.1.1",
            dst_ip="2.2.2.2",
            proto="UDP",
            length=64,
            dst_port=53,
        )
    )
    client = TestClient(app)
    with client.websocket_connect("/ws/stats") as ws:
        message = ws.receive_json()
    assert "throughput" in message
    assert "totals" in message
    assert "status" in message


def test_hosts_endpoint(app_with_fakes):
    app, _, _, _, hosts, _ = app_with_fakes
    hosts.observe(HostObservation(
        ip="10.0.0.5", timestamp=100.0, bytes_seen=200, direction="src",
        mac="80:a9:97:11:22:33",
    ))
    client = TestClient(app)
    resp = client.get("/api/hosts")
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 1
    assert body["hosts"][0]["ip"] == "10.0.0.5"
    assert body["hosts"][0]["vendor"] == "Apple"


def test_host_drilldown_endpoint(app_with_fakes):
    import time
    app, store, _, _, hosts, _ = app_with_fakes
    now = time.time()
    hosts.observe(HostObservation(
        ip="10.0.0.5", timestamp=now, bytes_seen=200, direction="src",
        mac="80:a9:97:11:22:33", peer_ip="1.1.1.1", proto="TCP", service="HTTPS",
    ))
    store.record(PacketRecord(
        timestamp=now, src_ip="10.0.0.5", dst_ip="1.1.1.1",
        proto="TCP", length=200, dst_port=443,
    ))
    client = TestClient(app)
    resp = client.get("/api/host/10.0.0.5")
    assert resp.status_code == 200
    body = resp.json()
    assert body["host"]["ip"] == "10.0.0.5"
    assert body["host"]["vendor"] == "Apple"
    assert any(p["ip"] == "1.1.1.1" for p in body["host"]["top_peers"])
    assert any(p["name"] == "TCP" for p in body["host"]["top_protocols"])
    assert "throughput" in body
    assert body["totals_window"]["bytes"] == 200


def test_host_drilldown_404_for_unknown(app_with_fakes):
    app, *_ = app_with_fakes
    client = TestClient(app)
    resp = client.get("/api/host/9.9.9.9")
    assert resp.status_code == 404


def test_insights_endpoint(app_with_fakes):
    app, _, _, _, _, insights = app_with_fakes
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, UDP
    pkt = IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=1, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    insights.observe(pkt, timestamp=100.0)
    client = TestClient(app)
    resp = client.get("/api/insights")
    assert resp.status_code == 200
    body = resp.json()
    assert any(ev["qname"] == "example.com" for ev in body["dns"])
    assert any(d["name"] == "example.com" for d in body["top_domains"])


def test_insights_endpoint_filters_by_client(app_with_fakes):
    app, _, _, _, _, insights = app_with_fakes
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, UDP
    insights.observe(
        IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=1, dport=53) / DNS(rd=1, qd=DNSQR(qname="phone.example")),
        timestamp=100.0,
    )
    insights.observe(
        IP(src="10.0.0.7", dst="8.8.8.8") / UDP(sport=1, dport=53) / DNS(rd=1, qd=DNSQR(qname="tv.example")),
        timestamp=100.0,
    )
    client = TestClient(app)
    resp = client.get("/api/insights?client=10.0.0.5")
    assert resp.status_code == 200
    body = resp.json()
    qnames = [ev["qname"] for ev in body["dns"]]
    assert "phone.example" in qnames
    assert "tv.example" not in qnames


def test_insights_default_excludes_noise(app_with_fakes):
    app, _, _, _, _, insights = app_with_fakes
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, UDP
    insights.observe(
        IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=1, dport=53) / DNS(rd=1, qd=DNSQR(qname="1.1.168.192.in-addr.arpa")),
        timestamp=100.0,
    )
    insights.observe(
        IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=1, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com")),
        timestamp=100.0,
    )
    client = TestClient(app)
    body = client.get("/api/insights").json()
    qnames = [ev["qname"] for ev in body["dns"]]
    assert "example.com" in qnames
    assert "1.1.168.192.in-addr.arpa" not in qnames

    # include_noise=true returns everything
    body = client.get("/api/insights?include_noise=true").json()
    qnames = [ev["qname"] for ev in body["dns"]]
    assert "1.1.168.192.in-addr.arpa" in qnames


def test_host_drilldown_includes_insights(app_with_fakes):
    import time as _t
    app, store, _, _, hosts, insights = app_with_fakes
    now = _t.time()
    hosts.observe(HostObservation(
        ip="10.0.0.5", timestamp=now, bytes_seen=100, direction="src",
        mac="80:a9:97:11:22:33",
    ))
    from scapy.layers.dns import DNS, DNSQR
    from scapy.layers.inet import IP, UDP
    insights.observe(
        IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=1, dport=53) / DNS(rd=1, qd=DNSQR(qname="phone.example")),
        timestamp=now,
    )
    insights.observe(
        IP(src="10.0.0.5", dst="8.8.8.8") / UDP(sport=1, dport=53) / DNS(rd=1, qd=DNSQR(qname="www.pornhub.com")),
        timestamp=now,
    )
    client = TestClient(app)
    body = client.get("/api/host/10.0.0.5").json()
    assert "insights" in body
    insights_body = body["insights"]
    qnames = [ev["qname"] for ev in insights_body["dns"]]
    assert "phone.example" in qnames
    assert "www.pornhub.com" in qnames
    assert any(a["category"] == "adult" for a in insights_body["alerts"])
