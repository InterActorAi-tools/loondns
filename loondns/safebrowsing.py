"""Google Safe Browsing lookups.

Content-based abuse detection: instead of guessing which *names* look bad
(unwinnable — "garanti" is just "guarantee" in Turkish), we ask Google whether
the URL a name points to is on its known phishing/malware lists. Near-zero false
positives, language-agnostic. Matches are flagged for human review, never acted
on automatically.

Needs LOONDNS_SAFEBROWSING_API_KEY (free: a Google Cloud project with the Safe
Browsing API enabled). Without it, check_urls() is a no-op.
"""
from __future__ import annotations

import logging

import httpx

from .config import get_settings

log = logging.getLogger("loondns.safebrowsing")

_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
_THREAT_TYPES = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"]
_BATCH = 500  # API cap per request


def check_urls(urls: list[str]) -> dict[str, str]:
    """Return {url: threat_type} for URLs Google flags. Empty if no key/matches."""
    key = get_settings().safebrowsing_api_key
    if not key or not urls:
        return {}

    out: dict[str, str] = {}
    with httpx.Client(timeout=20) as client:
        for i in range(0, len(urls), _BATCH):
            chunk = urls[i : i + _BATCH]
            body = {
                "client": {"clientId": "loondns", "clientVersion": "1.0"},
                "threatInfo": {
                    "threatTypes": _THREAT_TYPES,
                    "platformTypes": ["ANY_PLATFORM"],
                    "threatEntryTypes": ["URL"],
                    "threatEntries": [{"url": u} for u in chunk],
                },
            }
            try:
                resp = client.post(_ENDPOINT, params={"key": key}, json=body)
                resp.raise_for_status()
            except Exception:
                log.exception("safe browsing request failed")
                continue
            for match in resp.json().get("matches", []):
                url = match.get("threat", {}).get("url")
                if url:
                    out[url] = match.get("threatType", "UNKNOWN")
    return out
