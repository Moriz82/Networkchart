"""HostStore - per-host accumulator built from passive observations.

Unlike StatsStore (rolling window of recent traffic), HostStore is a long-lived
catalog of every device the sniffer has seen since startup. Each row tracks
identity (IP, MAC, vendor, hostname, mDNS name), traffic counters, and
first/last seen timestamps. The drilldown view also keeps per-host peer /
protocol / service breakdowns since startup (no rolling window).
"""
from __future__ import annotations

import threading
from collections import defaultdict
from dataclasses import dataclass
from typing import Optional

from networkchart.oui import lookup_vendor


def _new_counter() -> dict:
    return {"bytes": 0, "packets": 0}


@dataclass
class HostObservation:
    ip: str
    timestamp: float
    bytes_seen: int
    direction: str  # "src" - host is the sender; "dst" - host is the receiver
    mac: Optional[str] = None
    hostname: Optional[str] = None
    mdns_name: Optional[str] = None
    peer_ip: Optional[str] = None
    proto: Optional[str] = None
    service: Optional[str] = None


class HostStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._hosts: dict[str, dict] = {}

    def observe(self, observation: HostObservation) -> None:
        with self._lock:
            host = self._hosts.get(observation.ip)
            if host is None:
                host = {
                    "ip": observation.ip,
                    "mac": None,
                    "vendor": None,
                    "hostname": None,
                    "mdns_name": None,
                    "first_seen": observation.timestamp,
                    "last_seen": observation.timestamp,
                    "bytes_sent": 0,
                    "bytes_received": 0,
                    "packets_sent": 0,
                    "packets_received": 0,
                    "peers": defaultdict(_new_counter),
                    "protos": defaultdict(_new_counter),
                    "services": defaultdict(_new_counter),
                }
                self._hosts[observation.ip] = host

            if observation.timestamp > host["last_seen"]:
                host["last_seen"] = observation.timestamp
            if observation.timestamp < host["first_seen"]:
                host["first_seen"] = observation.timestamp

            if observation.direction == "src":
                host["bytes_sent"] += observation.bytes_seen
                host["packets_sent"] += 1
            elif observation.direction == "dst":
                host["bytes_received"] += observation.bytes_seen
                host["packets_received"] += 1

            if observation.peer_ip:
                peer = host["peers"][observation.peer_ip]
                peer["bytes"] += observation.bytes_seen
                peer["packets"] += 1
            if observation.proto:
                p = host["protos"][observation.proto]
                p["bytes"] += observation.bytes_seen
                p["packets"] += 1
            if observation.service:
                s = host["services"][observation.service]
                s["bytes"] += observation.bytes_seen
                s["packets"] += 1

            if host["mac"] is None and observation.mac:
                host["mac"] = observation.mac
                host["vendor"] = lookup_vendor(observation.mac)
            if host["hostname"] is None and observation.hostname:
                host["hostname"] = observation.hostname
            if host["mdns_name"] is None and observation.mdns_name:
                host["mdns_name"] = observation.mdns_name

    def get(self, ip: str) -> Optional[dict]:
        with self._lock:
            host = self._hosts.get(ip)
            return _to_summary(host) if host is not None else None

    def snapshot(self) -> list[dict]:
        with self._lock:
            rows = [_to_summary(h) for h in self._hosts.values()]
        rows.sort(key=lambda r: r["last_seen"], reverse=True)
        return rows

    def get_detailed(self, ip: str, top_n: int = 10) -> Optional[dict]:
        with self._lock:
            host = self._hosts.get(ip)
            if host is None:
                return None
            base = _to_summary(host)
            base["top_peers"] = _top(host["peers"], "ip", top_n)
            base["top_protocols"] = _top(host["protos"], "name", top_n)
            base["top_services"] = _top(host["services"], "name", top_n)
            return base

    def host_count(self) -> int:
        with self._lock:
            return len(self._hosts)


_SUMMARY_KEYS = (
    "ip", "mac", "vendor", "hostname", "mdns_name",
    "first_seen", "last_seen",
    "bytes_sent", "bytes_received", "packets_sent", "packets_received",
)


def _to_summary(host: dict) -> dict:
    return {k: host[k] for k in _SUMMARY_KEYS}


def _top(agg: dict, key_name: str, n: int) -> list:
    return sorted(
        ({key_name: key, **counter} for key, counter in agg.items()),
        key=lambda row: row["bytes"],
        reverse=True,
    )[:n]
