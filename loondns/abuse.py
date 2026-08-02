"""Input validation, reserved names, and rate limiting.

The abuse surface of a free public ddns service is names and update volume.
This module is the single choke point for both.
"""
from __future__ import annotations

import ipaddress
import re
import threading
import time

# Labels: RFC 1035 preferred syntax, 1-63 chars, no leading/trailing hyphen.
_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

# Never hand these out — they collide with infra or are classic phishing bait.
RESERVED_NAMES: frozenset[str] = frozenset(
    {
        # infrastructure
        "www", "ns", "ns1", "ns2", "ns3", "mail", "smtp", "imap", "pop", "mx",
        "webmail", "email", "ftp", "sftp", "ssh", "vpn", "proxy", "gateway",
        "dns", "dhcp", "api", "app", "admin", "administrator", "root", "sys",
        "system", "host", "static", "cdn", "assets", "img", "images", "media",
        "status", "health", "healthz", "metrics", "grafana", "kibana",
        "dashboard", "panel", "console", "portal", "account", "accounts",
        "auth", "login", "logout", "signin", "signup", "register", "oauth",
        "sso", "billing", "pay", "payment", "payments", "checkout", "test",
        "dev", "staging", "prod", "production", "example", "localhost",
        "_acme-challenge", "autodiscover", "autoconfig", "cpanel", "whm",
        # brand / phishing bait
        "google", "gmail", "apple", "icloud", "microsoft", "office", "office365",
        "outlook", "amazon", "aws", "paypal", "stripe", "visa", "mastercard",
        "facebook", "instagram", "whatsapp", "meta", "netflix", "spotify",
        "coinbase", "binance", "metamask", "bank", "secure", "verify",
        "verification", "wallet", "crypto", "support", "helpdesk",
    }
)

# Substrings that, when combined with anything, smell like credential phishing.
# Applied to the whole label; matches are refused with a clear message.
_PHISHY_SUBSTRINGS: tuple[str, ...] = (
    "paypal", "appleid", "icloud", "signin", "login", "verify", "secure-",
    "-secure", "account-", "-account", "wallet", "metamask", "coinbase",
    "binance", "netflix", "microsoft", "office365", "-support",
)


class ValidationError(ValueError):
    """Raised for user-facing validation failures. Message is safe to show."""


def normalize_label(raw: str) -> str:
    return (raw or "").strip().lower().rstrip(".")


def validate_label(raw: str) -> str:
    """Validate and normalize a requested host label. Returns the clean label."""
    label = normalize_label(raw)
    if not label:
        raise ValidationError("Name is required.")
    if len(label) > 63:
        raise ValidationError("Name must be 63 characters or fewer.")
    if len(label) < 2:
        raise ValidationError("Name must be at least 2 characters.")
    if not _LABEL_RE.match(label):
        raise ValidationError(
            "Name may contain only letters, digits and hyphens, and cannot "
            "start or end with a hyphen."
        )
    if label.startswith("xn--"):
        raise ValidationError("Punycode names are not allowed.")
    if label in RESERVED_NAMES:
        raise ValidationError("That name is reserved.")
    for bad in _PHISHY_SUBSTRINGS:
        if bad in label:
            raise ValidationError("That name looks like it impersonates a brand and is not allowed.")
    return label


_USERNAME_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._-]{0,38}[a-z0-9])?$")


def validate_username(raw: str) -> str:
    """Validate a username. Looser than a DNS label — reserved/brand rules for
    hostnames must not lock people out of their own account (e.g. 'admin')."""
    name = normalize_label(raw)
    if not name:
        raise ValidationError("Username is required.")
    if not _USERNAME_RE.match(name):
        raise ValidationError("Invalid username.")
    return name


def validate_ip(raw: str, family: str) -> str:
    """Validate an A (family='4') or AAAA (family='6') address. Returns canonical form."""
    raw = (raw or "").strip()
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        raise ValidationError(f"'{raw}' is not a valid IP address.")
    if family == "4" and addr.version != 4:
        raise ValidationError("Expected an IPv4 address for an A record.")
    if family == "6" and addr.version != 6:
        raise ValidationError("Expected an IPv6 address for an AAAA record.")
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        raise ValidationError("That IP address range is not allowed.")
    return str(addr)


def validate_txt(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        raise ValidationError("TXT value is required.")
    if len(raw) > 255:
        raise ValidationError("TXT value must be 255 characters or fewer.")
    return raw


class RateLimiter:
    """Simple in-process sliding-window limiter. Fine for a single node; back
    with Redis if you ever run more than one web process."""

    def __init__(self) -> None:
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window_seconds: float) -> bool:
        """Return True if the action is allowed (and record it), else False."""
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            bucket = [t for t in self._hits.get(key, ()) if t > cutoff]
            if len(bucket) >= limit:
                self._hits[key] = bucket
                return False
            bucket.append(now)
            self._hits[key] = bucket
            return True


rate_limiter = RateLimiter()
