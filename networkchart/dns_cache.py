"""Asynchronous reverse-DNS cache.

The cache is non-blocking by design: lookup() returns whatever is currently
cached and schedules a background resolution if the entry is missing or
expired. The web tick reads the cache when serializing each snapshot, so
slow DNS never blocks the dashboard.
"""
from __future__ import annotations

import asyncio
import socket
import time
from typing import Awaitable, Callable, Optional

Resolver = Callable[[str], Awaitable[Optional[str]]]


async def system_resolver(ip: str) -> Optional[str]:
    """Default resolver - delegates to the OS via getnameinfo in a thread."""
    try:
        loop = asyncio.get_running_loop()
        host, _ = await loop.getnameinfo((ip, 0), 0)
    except (OSError, socket.gaierror):
        return None
    if host == ip:
        return None
    return host


class DnsCache:
    def __init__(self, ttl: float = 300.0, resolver: Optional[Resolver] = None):
        self._ttl = ttl
        self._resolver: Resolver = resolver or system_resolver
        self._cache: dict[str, tuple[Optional[str], float]] = {}
        self._inflight: set[str] = set()

    def lookup(self, ip: str) -> Optional[str]:
        now = time.monotonic()
        entry = self._cache.get(ip)
        if entry is not None and entry[1] > now:
            return entry[0]
        self._schedule(ip)
        return entry[0] if entry is not None else None

    def _schedule(self, ip: str) -> None:
        if ip in self._inflight:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._inflight.add(ip)
        loop.create_task(self._resolve(ip))

    async def _resolve(self, ip: str) -> None:
        try:
            host = await self._resolver(ip)
        except Exception:
            host = None
        self._cache[ip] = (host, time.monotonic() + self._ttl)
        self._inflight.discard(ip)

    def decorate(self, rows: list[dict]) -> list[dict]:
        return [{**row, "host": self.lookup(row["ip"])} for row in rows]
