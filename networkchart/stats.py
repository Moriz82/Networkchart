"""StatsStore - thread-safe rolling-window aggregation of packet records.

The store keeps per-second buckets of counters. Snapshots aggregate across
the buckets currently inside the rolling window and return a JSON-friendly
dict the web layer can hand to the browser.
"""
from __future__ import annotations

import threading
from collections import defaultdict
from dataclasses import dataclass
from typing import Optional

from networkchart.services import resolve_service


@dataclass
class PacketRecord:
    timestamp: float
    src_ip: str
    dst_ip: str
    proto: str
    length: int
    src_port: Optional[int] = None
    dst_port: Optional[int] = None


def _new_counter() -> dict:
    return {"bytes": 0, "packets": 0}


def _new_bucket() -> dict:
    return {
        "bytes": 0,
        "packets": 0,
        "src": defaultdict(_new_counter),
        "dst": defaultdict(_new_counter),
        "proto": defaultdict(_new_counter),
        "service": defaultdict(_new_counter),
    }


class StatsStore:
    def __init__(self, window_seconds: int = 300):
        self.window_seconds = window_seconds
        self._lock = threading.Lock()
        self._buckets: dict[int, dict] = {}

    def record(self, packet: PacketRecord) -> None:
        sec = int(packet.timestamp)
        length = packet.length
        with self._lock:
            bucket = self._buckets.get(sec)
            if bucket is None:
                bucket = _new_bucket()
                self._buckets[sec] = bucket
            bucket["bytes"] += length
            bucket["packets"] += 1
            bucket["src"][packet.src_ip]["bytes"] += length
            bucket["src"][packet.src_ip]["packets"] += 1
            bucket["dst"][packet.dst_ip]["bytes"] += length
            bucket["dst"][packet.dst_ip]["packets"] += 1
            bucket["proto"][packet.proto]["bytes"] += length
            bucket["proto"][packet.proto]["packets"] += 1
            service_name = resolve_service(packet.proto, packet.dst_port)
            if service_name is not None:
                bucket["service"][service_name]["bytes"] += length
                bucket["service"][service_name]["packets"] += 1

    def snapshot(self, now: float, top_n: int = 10, host_filter: Optional[str] = None) -> dict:
        last_sec = int(now)
        first_sec = last_sec - self.window_seconds + 1
        src_agg: dict = defaultdict(_new_counter)
        dst_agg: dict = defaultdict(_new_counter)
        proto_agg: dict = defaultdict(_new_counter)
        svc_agg: dict = defaultdict(_new_counter)
        totals_bytes = 0
        totals_packets = 0
        points = []

        with self._lock:
            stale = [sec for sec in self._buckets if sec < first_sec]
            for sec in stale:
                del self._buckets[sec]

            for sec in range(first_sec, last_sec + 1):
                bucket = self._buckets.get(sec)
                if bucket is None:
                    points.append({"t": sec, "bytes": 0, "packets": 0})
                    continue

                if host_filter is not None:
                    src_counter = bucket["src"].get(host_filter)
                    dst_counter = bucket["dst"].get(host_filter)
                    bucket_bytes = (src_counter["bytes"] if src_counter else 0) + (
                        dst_counter["bytes"] if dst_counter else 0
                    )
                    bucket_packets = (src_counter["packets"] if src_counter else 0) + (
                        dst_counter["packets"] if dst_counter else 0
                    )
                    points.append({"t": sec, "bytes": bucket_bytes, "packets": bucket_packets})
                    totals_bytes += bucket_bytes
                    totals_packets += bucket_packets
                    continue

                points.append(
                    {"t": sec, "bytes": bucket["bytes"], "packets": bucket["packets"]}
                )
                totals_bytes += bucket["bytes"]
                totals_packets += bucket["packets"]
                _merge(src_agg, bucket["src"])
                _merge(dst_agg, bucket["dst"])
                _merge(proto_agg, bucket["proto"])
                _merge(svc_agg, bucket["service"])

        return {
            "window_seconds": self.window_seconds,
            "totals": {"bytes": totals_bytes, "packets": totals_packets},
            "talkers": _top(src_agg, "ip", top_n),
            "destinations": _top(dst_agg, "ip", top_n),
            "protocols": _top(proto_agg, "name", top_n),
            "services": _top(svc_agg, "name", top_n),
            "throughput": {
                "window_seconds": self.window_seconds,
                "points": points,
            },
            "host_filter": host_filter,
        }


def _merge(into: dict, source: dict) -> None:
    for key, counter in source.items():
        target = into[key]
        target["bytes"] += counter["bytes"]
        target["packets"] += counter["packets"]


def _top(agg: dict, key_name: str, n: int) -> list:
    return sorted(
        ({key_name: key, **counter} for key, counter in agg.items()),
        key=lambda row: row["bytes"],
        reverse=True,
    )[:n]
