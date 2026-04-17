"""DNS / SNI -> category labels.

Used by InsightsStore to tag every observed domain so the dashboard can:
  - hide infrastructure noise (in-addr.arpa, .local, .lan, ...)
  - flag content categories (adult, gambling, ...) the household admin
    cares about
  - support per-user extensions via a JSON file

Built-in lists are deliberately small. Extend them in
~/.networkchart/categories.json or whichever path you pass to load_categorizer.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, Optional

# Suffixes/needles that mean "infrastructure noise, hide by default".
_NOISE_SUFFIXES: tuple[str, ...] = (
    ".in-addr.arpa",
    ".ip6.arpa",
    ".local",
    ".localdomain",
    ".lan",
    ".home.arpa",
    ".home",
)

# Built-in category seed - small starter list of well-known patterns.
# Substring matches against the lowercased qname/SNI hostname.
_BUILTIN_CATEGORIES: dict[str, list[str]] = {
    "adult": [
        "pornhub", "xvideos", "xnxx", "xhamster", "youporn", "redtube",
        "onlyfans", "chaturbate", "stripchat", "bongacams", "livejasmin",
        "camsoda", "spankbang", "eporner", "tube8", "brazzers",
        "jav.guru", "jable.tv", "hanime", "nhentai", "e-hentai",
        "rule34.xxx", "rule34video", "gelbooru", "danbooru", "hentaihaven",
        "missav", "javhd", "javbus", "javlibrary",
        "fapello", "fap.to", "thotsbay", "thothub",
        "xxx.com", "porn.com", "sex.com", "adult-empire",
    ],
    "gambling": [
        "bet365", "draftkings", "fanduel", "pokerstars", "bovada",
        "caesars.com", "betmgm", "888.com", "stake.com", "hardrockcasino",
        "ggpoker", "888poker", "americascardroom",
    ],
    "social_chat": [
        "tiktok", "snapchat", "discord", "reddit", "instagram",
        "twitter", "x.com", "telegram", "kik.com", "omegle",
    ],
    "ads_telemetry": [
        "doubleclick.net", "googletagmanager.com", "google-analytics.com",
        "googlesyndication", "scorecardresearch", "adservice.google",
        "amazon-adsystem", "criteo.com",
        "branch.io", "appsflyer.com", "adjust.com", "kochava.com",
    ],
}


def is_noise(domain: str) -> bool:
    """Return True for infrastructure / mDNS / reverse-DNS lookups."""
    if not domain:
        return False
    d = domain.lower().rstrip(".")
    for suffix in _NOISE_SUFFIXES:
        if d.endswith(suffix) or d == suffix.lstrip("."):
            return True
    return False


class Categorizer:
    def __init__(self, categories: dict[str, Iterable[str]]):
        # Compile each category's patterns to lowercase tuples for fast matching.
        self._cats: list[tuple[str, tuple[str, ...]]] = [
            (name, tuple(p.lower() for p in patterns))
            for name, patterns in categories.items()
        ]

    @classmethod
    def default(cls) -> "Categorizer":
        return cls(_BUILTIN_CATEGORIES)

    def classify(self, domain: Optional[str]) -> Optional[str]:
        if not domain:
            return None
        d = domain.lower().rstrip(".")
        if is_noise(d):
            return "noise"
        for category, patterns in self._cats:
            for pattern in patterns:
                if _pattern_matches(d, pattern):
                    return category
        return None


def _pattern_matches(domain: str, pattern: str) -> bool:
    """Match a single pattern against a domain.

    Patterns containing '.' are treated as exact-or-suffix domain matches:
        'pornhub.com' -> matches 'pornhub.com' and 'www.pornhub.com'
                         but NOT 'firefox.com' (substring trap)
    Patterns without '.' are treated as label-prefix matches:
        'pornhub' -> matches 'pornhub.com', 'www.pornhub.com', 'pornhub2.org'
                     because some label starts with 'pornhub'
    """
    if "." in pattern:
        return domain == pattern or domain.endswith("." + pattern)
    for label in domain.split("."):
        if label.startswith(pattern):
            return True
    return False


def load_categorizer(path: Optional[Path] = None) -> Categorizer:
    """Load a Categorizer with built-ins merged with user extensions.

    The user file (if present) is a JSON object: {"category": ["pattern", ...]}.
    User patterns are appended to the built-in lists. New categories are added.
    """
    merged: dict[str, list[str]] = {k: list(v) for k, v in _BUILTIN_CATEGORIES.items()}
    if path is not None and Path(path).exists():
        try:
            user = json.loads(Path(path).read_text())
        except (OSError, json.JSONDecodeError):
            user = {}
        for cat, patterns in user.items():
            if isinstance(patterns, list):
                merged.setdefault(cat, []).extend(str(p) for p in patterns)
    return Categorizer(merged)


_default_instance: Optional[Categorizer] = None


def categorize(domain: Optional[str]) -> Optional[str]:
    """Module-level convenience that classifies via the built-in default."""
    global _default_instance
    if _default_instance is None:
        _default_instance = Categorizer.default()
    return _default_instance.classify(domain)
