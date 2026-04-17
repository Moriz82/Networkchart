"""Tests for DnsCache - reverse DNS with TTL and negative caching."""
import asyncio

import pytest

from networkchart.dns_cache import DnsCache


class FakeResolver:
    def __init__(self, mapping: dict[str, str | None]):
        self.mapping = mapping
        self.calls: list[str] = []

    async def __call__(self, ip: str) -> str | None:
        self.calls.append(ip)
        return self.mapping.get(ip)


async def test_lookup_returns_cached_hostname():
    resolver = FakeResolver({"1.1.1.1": "one.one.one.one"})
    cache = DnsCache(ttl=60.0, resolver=resolver)
    cache.lookup("1.1.1.1")  # initial miss returns None, schedules lookup
    await asyncio.sleep(0.05)
    assert cache.lookup("1.1.1.1") == "one.one.one.one"


async def test_lookup_returns_none_for_unknown_ip_initially():
    resolver = FakeResolver({})
    cache = DnsCache(ttl=60.0, resolver=resolver)
    assert cache.lookup("8.8.8.8") is None


async def test_failed_lookup_is_negatively_cached():
    resolver = FakeResolver({"8.8.8.8": None})
    cache = DnsCache(ttl=60.0, resolver=resolver)
    cache.lookup("8.8.8.8")
    await asyncio.sleep(0.05)
    assert cache.lookup("8.8.8.8") is None
    cache.lookup("8.8.8.8")
    cache.lookup("8.8.8.8")
    await asyncio.sleep(0.05)
    assert resolver.calls.count("8.8.8.8") == 1


async def test_no_repeated_resolver_calls_for_same_ip():
    resolver = FakeResolver({"1.2.3.4": "host.example"})
    cache = DnsCache(ttl=60.0, resolver=resolver)
    for _ in range(5):
        cache.lookup("1.2.3.4")
    await asyncio.sleep(0.05)
    assert resolver.calls.count("1.2.3.4") == 1


async def test_ttl_expiration_triggers_refetch():
    resolver = FakeResolver({"1.2.3.4": "first.example"})
    cache = DnsCache(ttl=0.05, resolver=resolver)
    cache.lookup("1.2.3.4")
    await asyncio.sleep(0.02)
    assert cache.lookup("1.2.3.4") == "first.example"
    await asyncio.sleep(0.06)
    resolver.mapping["1.2.3.4"] = "second.example"
    cache.lookup("1.2.3.4")
    await asyncio.sleep(0.02)
    assert cache.lookup("1.2.3.4") == "second.example"


async def test_decorate_attaches_hostnames():
    resolver = FakeResolver({"1.1.1.1": "one.example", "2.2.2.2": "two.example"})
    cache = DnsCache(ttl=60.0, resolver=resolver)
    cache.lookup("1.1.1.1")
    cache.lookup("2.2.2.2")
    await asyncio.sleep(0.05)
    rows = [{"ip": "1.1.1.1", "bytes": 100}, {"ip": "2.2.2.2", "bytes": 50}]
    decorated = cache.decorate(rows)
    assert decorated[0]["host"] == "one.example"
    assert decorated[1]["host"] == "two.example"
