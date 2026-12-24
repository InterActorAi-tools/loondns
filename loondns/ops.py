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


# --- SEO guide pages -----------------------------------------------------

GUIDES = {
    "duckdns-alternative": {
        "title": "A free, open-source DuckDNS alternative",
        "desc": "Looking for a DuckDNS alternative? LoonDNS is free and open-source with unlimited names, wildcard & IPv6 records, dyndns2 for routers, and Let's Encrypt DNS-01.",
        "html": """
<p>DuckDNS is great, but people look for an alternative when they hit its limits: only 5 subdomains per account, no wildcard records, a single closed-source operator, and no way to run it yourself.</p>
<p><b>LoonDNS</b> is a free, open-source dynamic DNS service built to go further:</p>
<ul class="muted">
  <li><b>Up to 25 names</b> per account (vs 5), each with A, AAAA, TXT <b>and wildcard</b>.</li>
  <li>Speaks the <b>DuckDNS update URL</b> <i>and</i> standard <b>dyndns2</b> (routers, ddclient, OPNsense) plus a REST API.</li>
  <li><b>IPv6</b> and first-class <b>Let's Encrypt DNS-01</b> for wildcard certs on a dynamic IP.</li>
  <li><b>Open source (MIT)</b> — self-host it for your own domain, or use the free instance. Runs on redundant nameservers.</li>
</ul>
<p>Migration is painless because the update endpoint is DuckDNS-compatible — point your existing client at <code>loondns.com</code> and change the token:</p>
<div class="snippet">curl "https://loondns.com/update?domains=YOURNAME&token=YOUR_TOKEN&ip=203.0.113.7"</div>
""",
    },
    "home-assistant": {
        "title": "Dynamic DNS for Home Assistant",
        "desc": "Free dynamic DNS for Home Assistant remote access — keep a name pointed at your home IP and get HTTPS with Let's Encrypt. Works via a rest_command or any dyndns2 client.",
        "html": """
<p>To reach Home Assistant from outside your network you need a stable name that follows your changing home IP — and ideally HTTPS. LoonDNS gives you both, free.</p>
<p><b>1.</b> Claim a name (e.g. <code>home</code>) and grab a token in the <a href="/">dashboard</a>. <b>2.</b> Point it at your WAN IP. <b>3.</b> Keep it updated — easiest is a <code>rest_command</code> in <code>configuration.yaml</code> triggered by a time automation:</p>
<div class="snippet">rest_command:
  loondns_update:
    url: "https://loondns.com/update?domains=home&token=YOUR_TOKEN"</div>
<p>Then use Let's Encrypt <b>DNS-01</b> to get a certificate (including wildcard) for <code>home.loondns.com</code> without opening port 80. Your router's dyndns2 client works too — see the <a href="/install">setup guide</a>.</p>
""",
    },
    "synology": {
        "title": "Dynamic DNS for a Synology NAS",
        "desc": "Set up free dynamic DNS on a Synology NAS with a custom DDNS provider so your NAS stays reachable at a fixed name behind a changing IP.",
        "html": """
<p>Keep your Synology NAS reachable at a name that follows your home IP, for free. DSM lets you add a custom DDNS provider:</p>
<p>Control Panel → <b>External Access → DDNS → Add → Customize provider</b>, then set the Query URL:</p>
<div class="snippet">https://loondns.com/update?domains=__HOSTNAME__&token=__PASSWORD__&ip=__MYIP__</div>
<p>Save, then add a DDNS entry using that provider: Hostname = your LoonDNS name, Username = anything, Password = your LoonDNS token. DSM will keep the record current. Full details in the <a href="/install">setup guide</a>; parameters in the <a href="/spec">API spec</a>.</p>
""",
    },
    "pfsense-opnsense": {
        "title": "Dynamic DNS for pfSense and OPNsense",
        "desc": "Configure free dynamic DNS on pfSense or OPNsense with a custom / dyndns2 provider to keep your firewall's WAN name current automatically.",
        "html": """
<p>Run your DDNS updates straight from your firewall. LoonDNS works with both pfSense and OPNsense.</p>
<p><b>pfSense:</b> Services → Dynamic DNS → Add, Service type <b>Custom</b>:</p>
<div class="snippet">Update URL:   https://loondns.com/update?domains=YOURNAME&token=YOUR_TOKEN&ip=%IP%
Result Match: OK</div>
<p><b>OPNsense:</b> install <i>os-ddclient</i>, add an account with service <b>dyndns2</b>, server <code>loondns.com</code>, username anything, password your token, hostname <code>YOURNAME.loondns.com</code>.</p>
<p>More clients (OpenWrt, MikroTik, ddclient…) in the <a href="/install">setup guide</a>.</p>
""",
    },
}


@router.get("/guides")
def guides_index(request: Request):
    return templates.TemplateResponse(
        request, "guides.html",
        {"settings": get_settings(), "user": None, "flashes": [], "guides": GUIDES},
    )


@router.get("/guides/{slug}")
def guide(request: Request, slug: str):
    g = GUIDES.get(slug)
    if g is None:
        return RedirectResponse("/guides", status_code=302)
    return templates.TemplateResponse(
        request, "guide.html",
        {"settings": get_settings(), "user": None, "flashes": [], "g": g, "slug": slug},
    )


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

# Public, indexable pages (path, change-frequency).
_SITEMAP_PATHS = (
    ["/", "/install", "/spec", "/faq", "/check", "/status", "/guides", "/terms", "/abuse"]
    + [f"/guides/{s}" for s in GUIDES]
)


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
    base = get_settings().public_url
    urls = "".join(
        f"<url><loc>{base}{p}</loc><changefreq>weekly</changefreq></url>" for p in _SITEMAP_PATHS
    )
    xml = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{urls}</urlset>'
    return Response(content=xml, media_type="application/xml")
