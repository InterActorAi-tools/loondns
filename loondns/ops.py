"""Operational + public utility endpoints.

- /metrics   Prometheus gauges
- /ip        echo the caller's public IP (text or JSON) — handy for ddns scripts
- /check     look up what the world currently sees for a name (live)
- /status    public service health page
- /terms /abuse /spec /faq /install   policy + docs pages
"""
from __future__ import annotations

import datetime as dt

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, PlainTextResponse, RedirectResponse, Response
from sqlalchemy import func
from sqlalchemy.orm import Session

from . import __version__
from .abuse import normalize_label, rate_limiter
from .api import client_ip
from .config import get_settings
from .db import get_session
from .models import Host, Record, Token, User
from .web import templates  # reuse the configured Jinja env

router = APIRouter()

_STARTED = dt.datetime.now(dt.timezone.utc)
_resolver = None


def _res():
    global _resolver
    if _resolver is None:
        from .dnsserver import LoonDNSResolver

        _resolver = LoonDNSResolver()
    return _resolver


def _count(session, model, *where):
    q = session.query(func.count()).select_from(model)
    for w in where:
        q = q.filter(w)
    return q.scalar() or 0


@router.get("/metrics", response_class=PlainTextResponse)
def metrics(session: Session = Depends(get_session)):
    """Prometheus text-format gauges. Scrape from your monitoring stack."""
    lines = [
        "# HELP loondns_users_total Registered accounts.",
        "# TYPE loondns_users_total gauge",
        f"loondns_users_total {_count(session, User)}",
        f"loondns_users_banned {_count(session, User, User.is_banned.is_(True))}",
        "# HELP loondns_hosts_total Dynamic names.",
        "# TYPE loondns_hosts_total gauge",
        f"loondns_hosts_total {_count(session, Host)}",
        f"loondns_hosts_disabled {_count(session, Host, Host.disabled.is_(True))}",
        "# HELP loondns_records_total DNS records across all names.",
        "# TYPE loondns_records_total gauge",
        f"loondns_records_total {_count(session, Record)}",
        f"loondns_tokens_total {_count(session, Token)}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n")


# --- surprise feature 1: public IP echo ----------------------------------

@router.get("/ip", response_class=PlainTextResponse)
def ip_echo(request: Request):
    """Return the caller's public IP. `curl {{public_url}}/ip`. JSON via
    ?format=json or Accept: application/json."""
    ip = client_ip(request)
    wants_json = request.query_params.get("format") == "json" or "application/json" in request.headers.get("accept", "")
    if wants_json:
        return JSONResponse({"ip": ip})
    return PlainTextResponse(ip + "\n")


# --- surprise feature 2: live record checker -----------------------------

@router.get("/check")
def check(request: Request, name: str = ""):
    """Show what the world currently resolves for a LoonDNS name — a friendly
    dig for debugging your own updates."""
    from dnslib import RCODE

    settings = get_settings()
    result = None
    label = normalize_label(name).split(".")[0] if name else ""
    if label:
        if not rate_limiter.check(f"check:{client_ip(request)}", 60, 60):
            result = {"error": "Too many lookups — slow down a moment."}
        else:
            r = _res()
            base = settings.base_domain

            def contents(fqdn, qtype):
                return [rec[3] for rec in r.compute(fqdn, qtype).records]

            fqdn = f"{label}.{base}"
            a = contents(fqdn, "A")
            aaaa = contents(fqdn, "AAAA")
            txt = contents(f"_acme-challenge.{fqdn}", "TXT")
            nx = r.compute(fqdn, "A").rcode == RCODE.NXDOMAIN
            result = {"label": label, "fqdn": fqdn, "a": a, "aaaa": aaaa, "txt": txt,
                      "exists": (not nx) or bool(a or aaaa or txt)}
    return templates.TemplateResponse(
        request, "check.html",
        {"settings": settings, "user": None, "flashes": [], "result": result, "name": name},
    )


# --- surprise feature 3: public status page ------------------------------

@router.get("/status")
def status(request: Request, session: Session = Depends(get_session)):
    settings = get_settings()
    r = _res()
    dns_ok = bool(r.compute(f"{settings.health_name}.{settings.base_domain}", "TXT").records)
    uptime = dt.datetime.now(dt.timezone.utc) - _STARTED
    ctx = {
        "settings": settings, "user": None, "flashes": [],
        "dns_ok": dns_ok,
        "hosts": _count(session, Host),
        "users": _count(session, User),
        "records": _count(session, Record),
        "version": __version__,
        "uptime": _fmt_uptime(uptime),
    }
    return templates.TemplateResponse(request, "status.html", ctx)


def _fmt_uptime(delta: dt.timedelta) -> str:
    s = int(delta.total_seconds())
    d, s = divmod(s, 86400)
    h, s = divmod(s, 3600)
    m, _ = divmod(s, 60)
    parts = [f"{d}d" if d else "", f"{h}h" if h else "", f"{m}m"]
    return " ".join(p for p in parts if p) or "just now"


# --- static-ish pages ----------------------------------------------------

def _page(request: Request, name: str):
    return templates.TemplateResponse(request, name, {"settings": get_settings(), "user": None, "flashes": []})


@router.get("/terms")
def terms(request: Request):
    return _page(request, "terms.html")


@router.get("/abuse")
def abuse(request: Request):
    return _page(request, "abuse.html")


@router.get("/spec")
def spec(request: Request):
    return _page(request, "spec.html")


@router.get("/faq")
def faq(request: Request):
    return _page(request, "faq.html")


@router.get("/install")
def install(request: Request):
    return _page(request, "install.html")


@router.get("/.well-known/security.txt", response_class=PlainTextResponse)
def security_txt():
    """RFC 9116 security.txt. Expires is generated 1 year out so it stays valid."""
    s = get_settings()
    base = s.public_url
    expires = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=365)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = "\n".join(
        [
            f"Contact: mailto:security@{s.base_domain}",
            f"Contact: mailto:{s.abuse_email}",
            f"Contact: {base}/abuse",
            f"Expires: {expires}",
            "Preferred-Languages: en",
            f"Canonical: {base}/.well-known/security.txt",
            f"Policy: {base}/terms",
            "",
        ]
    )
    return PlainTextResponse(body)


# --- SEO: robots + sitemap ----------------------------------------------

# Static public, indexable pages. Blog posts are appended at render time.
_SITEMAP_PATHS = ["/", "/install", "/spec", "/faq", "/check", "/status", "/guides", "/terms", "/abuse"]


@router.get("/robots.txt", response_class=PlainTextResponse)
def robots():
    base = get_settings().public_url
    body = (
        "User-agent: *\n"
        "Allow: /\n"
        "Disallow: /admin\n"
        "Disallow: /api/\n"
        "Disallow: /metrics\n"
        "Disallow: /nic/\n"
        "Disallow: /update\n"
        f"\nSitemap: {base}/sitemap.xml\n"
    )
    return PlainTextResponse(body)


@router.get("/sitemap.xml")
def sitemap():
    from .blog import POSTS

    base = get_settings().public_url
    parts = [
        f"<url><loc>{base}{p}</loc><changefreq>weekly</changefreq></url>" for p in _SITEMAP_PATHS
    ]
    for post in POSTS:
        parts.append(
            f"<url><loc>{base}/guides/{post['slug']}</loc>"
            f"<lastmod>{post['date']}</lastmod><changefreq>monthly</changefreq></url>"
        )
    xml = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{"".join(parts)}</urlset>'
    return Response(content=xml, media_type="application/xml")
