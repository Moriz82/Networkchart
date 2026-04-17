"""Tests for InsightsStore - passive DNS / HTTP / TLS SNI parser."""
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP

from networkchart.insights import InsightsStore, parse_sni


def _dns(client_ip: str, qname: str) -> "Packet":
    return (
        IP(src=client_ip, dst="8.8.8.8")
        / UDP(sport=12345, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=qname, qtype="A"))
    )


# ---------- DNS ----------

class TestDns:
    def test_dns_query_recorded(self):
        store = InsightsStore(max_events=100)
        pkt = (
            IP(src="10.0.0.5", dst="8.8.8.8")
            / UDP(sport=12345, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="example.com", qtype="A"))
        )
        store.observe(pkt, timestamp=100.0)
        snap = store.snapshot()
        assert len(snap["dns"]) == 1
        ev = snap["dns"][0]
        assert ev["client"] == "10.0.0.5"
        assert ev["qname"] == "example.com"
        assert ev["qtype"] == "A"

    def test_dns_aggregated_top_domains(self):
        store = InsightsStore()
        for _ in range(5):
            pkt = (
                IP(src="10.0.0.5", dst="8.8.8.8")
                / UDP(sport=1, dport=53)
                / DNS(rd=1, qd=DNSQR(qname="example.com", qtype="A"))
            )
            store.observe(pkt, timestamp=100.0)
        pkt = (
            IP(src="10.0.0.5", dst="8.8.8.8")
            / UDP(sport=1, dport=53)
            / DNS(rd=1, qd=DNSQR(qname="other.org", qtype="A"))
        )
        store.observe(pkt, timestamp=100.0)
        snap = store.snapshot()
        assert snap["top_domains"][0] == {"name": "example.com", "queries": 5}

    def test_non_dns_packet_ignored(self):
        store = InsightsStore()
        pkt = IP(src="1.1.1.1", dst="2.2.2.2") / TCP(sport=1, dport=80)
        store.observe(pkt, timestamp=100.0)
        assert store.snapshot()["dns"] == []


# ---------- HTTP ----------

class TestHttp:
    def test_http_request_extracted(self):
        body = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\n\r\n"
        pkt = (
            IP(src="10.0.0.5", dst="93.184.216.34")
            / TCP(sport=12345, dport=80)
            / body
        )
        store = InsightsStore()
        store.observe(pkt, timestamp=100.0)
        snap = store.snapshot()
        assert len(snap["http"]) == 1
        ev = snap["http"][0]
        assert ev["client"] == "10.0.0.5"
        assert ev["host"] == "example.com"
        assert ev["path"] == "/index.html"
        assert ev["method"] == "GET"
        assert ev["user_agent"] == "curl/8.0"

    def test_post_with_long_path(self):
        body = b"POST /api/v1/login HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: 0\r\n\r\n"
        pkt = (
            IP(src="10.0.0.5", dst="93.184.216.34")
            / TCP(sport=1, dport=80)
            / body
        )
        store = InsightsStore()
        store.observe(pkt, timestamp=100.0)
        ev = store.snapshot()["http"][0]
        assert ev["method"] == "POST"
        assert ev["path"] == "/api/v1/login"

    def test_non_http_payload_on_port_80_ignored(self):
        pkt = (
            IP(src="10.0.0.5", dst="1.2.3.4")
            / TCP(sport=1, dport=80)
            / b"\x00\x01\x02 not http"
        )
        store = InsightsStore()
        store.observe(pkt, timestamp=100.0)
        assert store.snapshot()["http"] == []


# ---------- TLS SNI ----------

class TestSni:
    def _client_hello_with_sni(self, hostname: str) -> bytes:
        # Construct a minimal TLS 1.2 ClientHello with the SNI extension
        host_bytes = hostname.encode("ascii")
        # Server Name extension
        server_name = b"\x00" + len(host_bytes).to_bytes(2, "big") + host_bytes  # type=hostname
        server_name_list = len(server_name).to_bytes(2, "big") + server_name
        ext_data = server_name_list
        ext_sni = b"\x00\x00" + len(ext_data).to_bytes(2, "big") + ext_data
        extensions = ext_sni
        ext_total = len(extensions).to_bytes(2, "big") + extensions
        # ClientHello body
        legacy_version = b"\x03\x03"
        random = b"\xcc" * 32
        sid_len = b"\x00"
        cipher_suites = b"\x00\x02\x00\x2f"  # 1 cipher
        compression = b"\x01\x00"
        body = legacy_version + random + sid_len + cipher_suites + compression + ext_total
        # Handshake header: type=1 (ClientHello), length(3 bytes)
        handshake = b"\x01" + len(body).to_bytes(3, "big") + body
        # TLS record: type=22 (handshake), version=0x0301, length, handshake
        record = b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake
        return record

    def test_parse_sni_from_clienthello(self):
        ch = self._client_hello_with_sni("example.com")
        assert parse_sni(ch) == "example.com"

    def test_parse_sni_returns_none_for_garbage(self):
        assert parse_sni(b"") is None
        assert parse_sni(b"\x00" * 200) is None
        assert parse_sni(b"hello world") is None

    def test_sni_event_in_store(self):
        ch = self._client_hello_with_sni("api.example.com")
        pkt = (
            IP(src="10.0.0.5", dst="1.2.3.4")
            / TCP(sport=12345, dport=443)
            / ch
        )
        store = InsightsStore()
        store.observe(pkt, timestamp=100.0)
        snap = store.snapshot()
        assert len(snap["sni"]) == 1
        ev = snap["sni"][0]
        assert ev["client"] == "10.0.0.5"
        assert ev["server"] == "1.2.3.4"
        assert ev["host"] == "api.example.com"


# ---------- Rolling buffer ----------

class TestRollingBuffer:
    def test_old_events_evicted_when_max_reached(self):
        store = InsightsStore(max_events=3)
        for i in range(5):
            pkt = (
                IP(src=f"10.0.0.{i}", dst="8.8.8.8")
                / UDP(sport=1, dport=53)
                / DNS(rd=1, qd=DNSQR(qname=f"host{i}.example", qtype="A"))
            )
            store.observe(pkt, timestamp=100.0 + i)
        snap = store.snapshot()
        # Only the most recent 3 are kept
        assert len(snap["dns"]) == 3
        clients = [ev["client"] for ev in snap["dns"]]
        assert clients == ["10.0.0.4", "10.0.0.3", "10.0.0.2"]


# ---------- new: noise filter, client filter, categorization ----------

class TestNoiseFilter:
    def test_default_snapshot_excludes_noise(self):
        store = InsightsStore()
        store.observe(_dns("10.0.0.5", "1.1.168.192.in-addr.arpa"), timestamp=100.0)
        store.observe(_dns("10.0.0.5", "router.local"), timestamp=100.0)
        store.observe(_dns("10.0.0.5", "example.com"), timestamp=100.0)
        snap = store.snapshot()
        qnames = [ev["qname"] for ev in snap["dns"]]
        assert "example.com" in qnames
        assert "1.1.168.192.in-addr.arpa" not in qnames
        assert "router.local" not in qnames

    def test_include_noise_returns_everything(self):
        store = InsightsStore()
        store.observe(_dns("10.0.0.5", "1.1.168.192.in-addr.arpa"), timestamp=100.0)
        store.observe(_dns("10.0.0.5", "example.com"), timestamp=100.0)
        snap = store.snapshot(exclude_noise=False)
        assert len(snap["dns"]) == 2

    def test_top_domains_skips_noise(self):
        store = InsightsStore()
        for _ in range(5):
            store.observe(_dns("10.0.0.5", "1.1.168.192.in-addr.arpa"), timestamp=100.0)
        store.observe(_dns("10.0.0.5", "example.com"), timestamp=100.0)
        snap = store.snapshot()
        names = [d["name"] for d in snap["top_domains"]]
        assert "1.1.168.192.in-addr.arpa" not in names
        assert "example.com" in names


class TestClientFilter:
    def test_filter_by_client_ip(self):
        store = InsightsStore()
        store.observe(_dns("10.0.0.5", "phone.example"), timestamp=100.0)
        store.observe(_dns("10.0.0.7", "tv.example"), timestamp=100.0)
        snap = store.snapshot(client="10.0.0.5")
        qnames = [ev["qname"] for ev in snap["dns"]]
        assert "phone.example" in qnames
        assert "tv.example" not in qnames

    def test_filter_unknown_client_returns_empty(self):
        store = InsightsStore()
        store.observe(_dns("10.0.0.5", "phone.example"), timestamp=100.0)
        snap = store.snapshot(client="10.0.0.99")
        assert snap["dns"] == []
        assert snap["top_domains"] == []


class TestCategoryTagging:
    def test_dns_event_tagged_with_category(self):
        store = InsightsStore()
        store.observe(_dns("10.0.0.5", "www.pornhub.com"), timestamp=100.0)
        snap = store.snapshot()
        ev = next(e for e in snap["dns"] if e["qname"] == "www.pornhub.com")
        assert ev["category"] == "adult"

    def test_unrelated_dns_has_none_category(self):
        store = InsightsStore()
        store.observe(_dns("10.0.0.5", "example.com"), timestamp=100.0)
        ev = store.snapshot()["dns"][0]
        assert ev.get("category") is None

    def test_alerts_endpoint_returns_only_flagged(self):
        store = InsightsStore()
        store.observe(_dns("10.0.0.5", "www.pornhub.com"), timestamp=100.0)
        store.observe(_dns("10.0.0.5", "example.com"), timestamp=100.0)
        snap = store.snapshot()
        alerts = snap.get("alerts", [])
        assert len(alerts) == 1
        assert alerts[0]["qname"] == "www.pornhub.com"
        assert alerts[0]["category"] == "adult"

    def test_alerts_filtered_by_client(self):
        store = InsightsStore()
        store.observe(_dns("10.0.0.5", "pornhub.com"), timestamp=100.0)
        store.observe(_dns("10.0.0.7", "xvideos.com"), timestamp=100.0)
        snap = store.snapshot(client="10.0.0.5")
        alerts = snap["alerts"]
        assert len(alerts) == 1
        assert alerts[0]["client"] == "10.0.0.5"
