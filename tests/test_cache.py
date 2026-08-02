"""Unit tests for the DNS answer cache (generation + TTL + size bound)."""
import time

from loondns import dnscache
from loondns.dnscache import Answer


def setup_function():
    dnscache.clear()


def test_hit_and_generation_invalidation():
    ans = Answer(0, [("x.loondns.test", "A", 60, "203.0.113.9")])
    dnscache.put("x.loondns.test", "A", ans, ttl=10, maxsize=100)
    assert dnscache.get("x.loondns.test", "A") is ans

    dnscache.bump_generation()  # any write invalidates everything
    assert dnscache.get("x.loondns.test", "A") is None


def test_ttl_zero_disables():
    dnscache.put("y.loondns.test", "A", Answer(0, []), ttl=0, maxsize=100)
    assert dnscache.get("y.loondns.test", "A") is None


def test_ttl_expiry():
    dnscache.put("z.loondns.test", "A", Answer(0, []), ttl=0.05, maxsize=100)
    assert dnscache.get("z.loondns.test", "A") is not None
    time.sleep(0.08)
    assert dnscache.get("z.loondns.test", "A") is None


def test_size_bound_evicts_oldest():
    for i in range(10):
        dnscache.put(f"h{i}.loondns.test", "A", Answer(0, []), ttl=10, maxsize=3)
    # Only the most-recent few survive; the cache never grows past the bound.
    survivors = sum(1 for i in range(10) if dnscache.get(f"h{i}.loondns.test", "A"))
    assert survivors <= 3
    assert dnscache.get("h9.loondns.test", "A") is not None  # newest kept
