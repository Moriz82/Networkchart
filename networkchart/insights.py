"""InsightsStore - passive parser for DNS, HTTP, and TLS SNI.

This module turns sniffed packets into 'activity' events the dashboard can
display: which DNS names are being looked up, what HTTP requests are going
out, and which TLS hostnames the SNI extension is exposing. None of this
decrypts anything; it only reads what's already in the clear.

Storage is a fixed-size rolling deque per category - oldest events fall
off when the deque is full. Each event is tagged with a category from
networkchart.categorize so the dashboard can hide noise and surface alerts.
"""
from __future__ import annotations

import struct
import threading
from collections import Counter, deque
from typing import Iterable, Optional

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.packet import Packet

from networkchart.categorize import Categorizer, is_noise


_DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
_HTTP_METHODS = (b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH", b"CONNECT")
# Categories that get surfaced in the red "alerts" panel. Other tagged
# categories (social_chat, ads_telemetry) still get a quiet label on their
# row but are not promoted to alerts.
_ALERT_CATEGORIES: set[str] = {"adult", "gambling"}


def parse_sni(payload: bytes) -> Optional[str]:
    """Extract the SNI hostname from a TLS ClientHello byte buffer.

    Returns None if the buffer is too short, isn't a TLS handshake, or
    doesn't contain a Server Name Indication extension. The parser is
    deliberately defensive - all length checks before slicing.
    """
    try:
        # TLS record header: type(1) + version(2) + length(2)
        if len(payload) < 5 or payload[0] != 0x16:
            return None
        # Handshake header: type(1) + length(3)
        i = 5
        if i + 4 > len(payload) or payload[i] != 0x01:  # ClientHello
            return None
        i += 4  # skip handshake header
        # legacy_version(2) + random(32)
        i += 2 + 32
        # session_id (1-byte length + data)
        if i >= len(payload):
            return None
        sid_len = payload[i]
        i += 1 + sid_len
        # cipher_suites (2-byte length + data)
        if i + 2 > len(payload):
            return None
        cs_len = struct.unpack(">H", payload[i:i + 2])[0]
        i += 2 + cs_len
        # compression_methods (1-byte length + data)
        if i + 1 > len(payload):
            return None
        cm_len = payload[i]
        i += 1 + cm_len
        # extensions (2-byte length + entries)
        if i + 2 > len(payload):
            return None
        ext_total = struct.unpack(">H", payload[i:i + 2])[0]
        i += 2
        end = min(len(payload), i + ext_total)
        while i + 4 <= end:
            ext_type = struct.unpack(">H", payload[i:i + 2])[0]
            ext_len = struct.unpack(">H", payload[i + 2:i + 4])[0]
            i += 4
            if i + ext_len > end:
                return None
            if ext_type == 0:  # server_name
                if ext_len < 5:
                    return None
                # server_name_list_length(2) + name_type(1) + name_length(2) + name
                name_type = payload[i + 2]
                if name_type != 0:  # 0 = host_name
                    return None
                name_len = struct.unpack(">H", payload[i + 3:i + 5])[0]
                if i + 5 + name_len > end:
                    return None
                return payload[i + 5:i + 5 + name_len].decode("ascii", errors="ignore")
            i += ext_len
    except (struct.error, IndexError, UnicodeDecodeError):
        return None
    return None


class InsightsStore:
    def __init__(
        self,
        max_events: int = 200,
        categorizer: Optional[Categorizer] = None,
        exclude_clients: Optional[Iterable[str]] = None,
    ):
        self._lock = threading.Lock()
        self._dns: deque = deque(maxlen=max_events)
        self._http: deque = deque(maxlen=max_events)
        self._sni: deque = deque(maxlen=max_events)
        self._domain_counts: Counter = Counter()
        self._categorizer = categorizer or Categorizer.default()
        self._max_events = max_events
        self._exclude_clients: set[str] = set(exclude_clients or ())

    def observe(self, pkt: Packet, timestamp: float) -> None:
        client_ip, server_ip = _ip_pair(pkt)
        if client_ip is None:
            return
        if client_ip in self._exclude_clients:
            return

        # DNS queries
        if pkt.haslayer(DNS) and pkt[DNS].qr == 0:
            qd = pkt[DNS].qd
            if qd is not None:
                if not isinstance(qd, list):
                    qd = [qd]
                for question in qd:
                    if isinstance(question, DNSQR):
                        qname = question.qname
                        if isinstance(qname, bytes):
                            qname = qname.decode("ascii", errors="ignore")
                        if qname.endswith("."):
                            qname = qname[:-1]
                        if qname:
                            qtype = _DNS_TYPES.get(int(question.qtype), str(question.qtype))
                            category = self._categorizer.classify(qname)
                            with self._lock:
                                self._dns.appendleft({
                                    "ts": timestamp,
                                    "client": client_ip,
                                    "qname": qname,
                                    "qtype": qtype,
                                    "category": category,
                                })
                                if category != "noise":
                                    self._domain_counts[qname] += 1
            return

        # TCP-payload-bearing flows: HTTP and TLS
        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            payload = bytes(tcp.payload) if tcp.payload else b""
            if not payload:
                return

            if _looks_like_http_request(payload):
                event = _parse_http_request(payload, client_ip)
                if event is not None:
                    event["ts"] = timestamp
                    with self._lock:
                        self._http.appendleft(event)
                return

            sni = parse_sni(payload)
            if sni is not None:
                category = self._categorizer.classify(sni)
                with self._lock:
                    self._sni.appendleft({
                        "ts": timestamp,
                        "client": client_ip,
                        "server": server_ip,
                        "host": sni,
                        "category": category,
                    })
                    if category != "noise":
                        self._domain_counts[sni] += 1

    def snapshot(
        self,
        top_n: int = 10,
        client: Optional[str] = None,
        exclude_noise: bool = True,
    ) -> dict:
        with self._lock:
            dns = list(self._dns)
            http = list(self._http)
            sni = list(self._sni)

        if client is not None:
            dns = [e for e in dns if e.get("client") == client]
            http = [e for e in http if e.get("client") == client]
            sni = [e for e in sni if e.get("client") == client]

        if exclude_noise:
            dns = [e for e in dns if e.get("category") != "noise"]
            sni = [e for e in sni if e.get("category") != "noise"]

        if client is None:
            top_domains_pairs = self._domain_counts.most_common(top_n)
        else:
            scoped: Counter = Counter()
            for e in dns:
                scoped[e["qname"]] += 1
            for e in sni:
                scoped[e["host"]] += 1
            top_domains_pairs = scoped.most_common(top_n)

        alerts = [
            e for e in dns if e.get("category") in _ALERT_CATEGORIES
        ] + [
            e for e in sni if e.get("category") in _ALERT_CATEGORIES
        ]

        return {
            "dns": dns,
            "http": http,
            "sni": sni,
            "top_domains": [{"name": name, "queries": count} for name, count in top_domains_pairs],
            "alerts": alerts,
        }


def _ip_pair(pkt: Packet) -> tuple[Optional[str], Optional[str]]:
    if pkt.haslayer(IP):
        return pkt[IP].src, pkt[IP].dst
    if pkt.haslayer(IPv6):
        return pkt[IPv6].src, pkt[IPv6].dst
    return None, None


def _looks_like_http_request(payload: bytes) -> bool:
    return any(payload.startswith(m + b" ") for m in _HTTP_METHODS)


def _parse_http_request(payload: bytes, client_ip: str) -> Optional[dict]:
    try:
        text = payload.decode("ascii", errors="strict")
    except UnicodeDecodeError:
        return None
    lines = text.split("\r\n")
    if not lines:
        return None
    request_line = lines[0].split(" ")
    if len(request_line) < 3:
        return None
    method, path, _ = request_line[:3]
    if not method.isupper() or not path.startswith("/"):
        return None
    host: Optional[str] = None
    user_agent: Optional[str] = None
    for line in lines[1:]:
        if not line:
            break
        if ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "host":
            host = value
        elif key == "user-agent":
            user_agent = value
    return {
        "client": client_ip,
        "method": method,
        "path": path,
        "host": host,
        "user_agent": user_agent,
    }
