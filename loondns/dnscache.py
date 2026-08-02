"""A tiny in-process answer cache for the authoritative resolver.

Why: a public authoritative server gets probed for reflection/amplification and
random-subdomain ("water torture") floods. Without a cache, every spoofed packet
is also a database query. A short-TTL cache absorbs that at almost zero cost.

Freshness has two layers:
  * a global generation counter, bumped on every write, invalidates instantly
    within the same process (the single-process `all` deployment);
  * a short absolute TTL bounds staleness across processes (a split web/dns
    deployment, where a write in the web process can't bump the dns process).

Cached values are plain answer data, not wire packets — the reply is rebuilt per
query so the DNS id/flags are always correct.
"""
from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field


@dataclass
class Answer:
    """A resolved answer, independent of any particular query packet."""

    rcode: int
    # (owner_name, rtype, ttl, content) tuples for the answer section.
    records: list[tuple[str, str, int, str]] = field(default_factory=list)
    # Include the zone SOA in the authority section (NXDOMAIN / NODATA).
    soa_authority: bool = False


_lock = threading.Lock()
_generation = 0
_cache: "OrderedDict[tuple[str, str], tuple[float, int, Answer]]" = OrderedDict()


def bump_generation() -> None:
    """Invalidate everything cached in this process (call after any write)."""
    global _generation
    with _lock:
        _generation += 1


def get(qname: str, qtype: str) -> Answer | None:
    key = (qname, qtype)
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
        if hit is None:
            return None
        expiry, gen, answer = hit
        if gen != _generation or expiry <= now:
            _cache.pop(key, None)
            return None
        _cache.move_to_end(key)  # LRU touch
        return answer


def put(qname: str, qtype: str, answer: Answer, ttl: float, maxsize: int) -> None:
    if ttl <= 0:
        return
    key = (qname, qtype)
    with _lock:
        _cache[key] = (time.monotonic() + ttl, _generation, answer)
        _cache.move_to_end(key)
        # Bounded FIFO/LRU eviction guards against unique-name floods.
        while len(_cache) > maxsize:
            _cache.popitem(last=False)


def clear() -> None:
    with _lock:
        _cache.clear()
