"""Capture worker - manages a Scapy sniffer thread that feeds the StatsStore.

Now also drives HostStore and (optionally) any other "sink" that wants to
see every packet alongside the rolling stats. Promiscuous mode is on by
default; monitor mode (Wi-Fi 802.11) is opt-in via the start() flag.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Optional, Protocol

from scapy.sendrecv import AsyncSniffer

from networkchart.hosts import HostStore
from networkchart.observe import packet_to_observations
from networkchart.packet import packet_to_record
from networkchart.stats import StatsStore

log = logging.getLogger(__name__)


class _SnifferLike(Protocol):
    def start(self) -> None: ...
    def stop(self, join: bool = True) -> None: ...


SnifferFactory = Callable[..., _SnifferLike]


def _default_factory(
    *,
    iface: str,
    prn,
    store: bool,
    filter: Optional[str],
    promisc: bool = True,
    monitor: bool = False,
) -> _SnifferLike:
    kwargs: dict[str, Any] = {"iface": iface, "prn": prn, "store": store, "promisc": promisc}
    if filter:
        kwargs["filter"] = filter
    if monitor:
        kwargs["monitor"] = True
    return AsyncSniffer(**kwargs)


PacketHandler = Callable[[Any], None]


class CaptureWorker:
    """Wraps an AsyncSniffer with start / pause / reconfigure semantics.

    The worker is intentionally non-async; it's owned by the FastAPI app and
    invoked from request handlers. The Scapy sniffer runs on its own thread.
    """

    def __init__(
        self,
        store: StatsStore,
        *,
        hosts: Optional[HostStore] = None,
        extra_handlers: Optional[list[PacketHandler]] = None,
        sniffer_factory: SnifferFactory = _default_factory,
    ):
        self._stats = store
        self._hosts = hosts
        self._extra_handlers = list(extra_handlers or [])
        self._factory = sniffer_factory
        self._lock = threading.Lock()
        self._sniffer: Optional[_SnifferLike] = None
        self._interface: Optional[str] = None
        self._filter: Optional[str] = None
        self._monitor: bool = False
        self._promisc: bool = True
        self._running = False
        self._error: Optional[str] = None

    def start(
        self,
        interface: str,
        bpf_filter: Optional[str],
        *,
        promisc: bool = True,
        monitor: bool = False,
    ) -> None:
        with self._lock:
            self._stop_locked()
            self._interface = interface
            self._filter = bpf_filter
            self._monitor = monitor
            self._promisc = promisc
            self._error = None
            try:
                self._sniffer = self._factory(
                    iface=interface,
                    prn=self._on_packet,
                    store=False,
                    filter=bpf_filter,
                    promisc=promisc,
                    monitor=monitor,
                )
                self._sniffer.start()
                self._running = True
            except Exception as exc:
                log.exception("CaptureWorker failed to start")
                self._sniffer = None
                self._running = False
                self._error = str(exc)

    def pause(self) -> None:
        with self._lock:
            self._stop_locked()

    def reconfigure(
        self,
        interface: str,
        bpf_filter: Optional[str],
        *,
        promisc: bool = True,
        monitor: bool = False,
    ) -> None:
        self.start(
            interface=interface,
            bpf_filter=bpf_filter,
            promisc=promisc,
            monitor=monitor,
        )

    def status(self) -> dict:
        with self._lock:
            return {
                "running": self._running,
                "interface": self._interface,
                "filter": self._filter,
                "promisc": self._promisc,
                "monitor": self._monitor,
                "error": self._error,
            }

    def shutdown(self) -> None:
        with self._lock:
            self._stop_locked()

    def _stop_locked(self) -> None:
        if self._sniffer is not None:
            try:
                self._sniffer.stop(join=True)
            except Exception:
                log.exception("CaptureWorker error while stopping sniffer")
            self._sniffer = None
        self._running = False

    def _on_packet(self, pkt) -> None:
        timestamp = time.time()
        try:
            record = packet_to_record(pkt, timestamp=timestamp)
            self._stats.record(record)
        except Exception:
            log.debug("stats.record failed", exc_info=True)

        if self._hosts is not None:
            try:
                for observation in packet_to_observations(pkt, timestamp=timestamp):
                    self._hosts.observe(observation)
            except Exception:
                log.debug("hosts.observe failed", exc_info=True)

        for handler in self._extra_handlers:
            try:
                handler(pkt)
            except Exception:
                log.debug("extra packet handler failed", exc_info=True)
