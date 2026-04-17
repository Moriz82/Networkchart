"""Tests for the categorize module - DNS/SNI -> category labels."""
import json

import pytest

from networkchart.categorize import (
    Categorizer,
    categorize,
    is_noise,
    load_categorizer,
)


# ---------- noise filter ----------

class TestNoise:
    def test_in_addr_arpa_is_noise(self):
        assert is_noise("1.1.168.192.in-addr.arpa") is True
        assert is_noise("100.1.168.192.in-addr.arpa.") is True

    def test_ipv6_arpa_is_noise(self):
        assert is_noise("8.b.d.0.1.0.0.2.ip6.arpa") is True

    def test_dot_local_is_noise(self):
        assert is_noise("my-laptop.local") is True
        assert is_noise("MyPrinter._http._tcp.local") is True

    def test_lan_local_domain_is_noise(self):
        assert is_noise("router.lan") is True
        assert is_noise("kali.localdomain") is True
        assert is_noise("home.arpa") is True
        assert is_noise("anything.home.arpa") is True

    def test_real_domain_is_not_noise(self):
        assert is_noise("example.com") is False
        assert is_noise("api.github.com") is False
        assert is_noise("artstation.com") is False


# ---------- categorize ----------

class TestCategorize:
    def test_known_adult_domain_tagged(self):
        c = Categorizer.default()
        assert c.classify("pornhub.com") == "adult"
        assert c.classify("www.pornhub.com") == "adult"
        assert c.classify("rt.pornhub.com") == "adult"

    def test_substring_matches_subdomain(self):
        c = Categorizer.default()
        assert c.classify("cdn.xvideos.com") == "adult"

    def test_unrelated_domain_returns_none(self):
        c = Categorizer.default()
        assert c.classify("example.com") is None
        assert c.classify("github.com") is None

    def test_noise_returns_noise_category(self):
        c = Categorizer.default()
        assert c.classify("1.1.168.192.in-addr.arpa") == "noise"
        assert c.classify("printer.local") == "noise"


# ---------- user extensions ----------

class TestUserExtensions:
    def test_user_can_add_custom_patterns(self, tmp_path):
        cfg = tmp_path / "categories.json"
        cfg.write_text(json.dumps({
            "adult": ["mycustomsite.com"],
            "gambling": ["bet.example"],
        }))
        c = load_categorizer(cfg)
        assert c.classify("mycustomsite.com") == "adult"
        assert c.classify("bet.example") == "gambling"

    def test_user_extensions_merge_with_builtin(self, tmp_path):
        cfg = tmp_path / "categories.json"
        cfg.write_text(json.dumps({"adult": ["mycustomsite.com"]}))
        c = load_categorizer(cfg)
        # Built-in still works
        assert c.classify("pornhub.com") == "adult"
        # And user's addition works
        assert c.classify("mycustomsite.com") == "adult"

    def test_missing_file_returns_default(self, tmp_path):
        c = load_categorizer(tmp_path / "does-not-exist.json")
        assert c.classify("pornhub.com") == "adult"


# ---------- module-level convenience ----------

class TestConvenienceCategorize:
    def test_categorize_function_uses_default(self):
        assert categorize("pornhub.com") == "adult"
        assert categorize("github.com") is None
        assert categorize("router.local") == "noise"
