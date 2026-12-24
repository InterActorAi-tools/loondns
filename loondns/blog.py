"""The LoonDNS blog: explainer + guide posts, with public comments.

Posts are metadata here; each body lives in templates/blog/<slug>.html so the
rich HTML + inline SVG diagrams stay editable. Comments are anonymous (display
name only), posted immediately but rate-limited per IP and honeypot-guarded;
admins moderate from the panel. Comment bodies are rendered escaped.
"""
from __future__ import annotations

import datetime as dt
import email.utils
import json

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy.orm import Session

from .abuse import rate_limiter
from .api import client_ip
from .auth import current_user
from .config import get_settings
from .db import get_session
from .models import Comment
from .web import _ctx, flash, templates

router = APIRouter()

# Newest first. `body` is the template partial under templates/.
POSTS: list[dict] = [
    {
        "slug": "what-is-dynamic-dns",
        "title": "What is dynamic DNS, and why would you need it?",
        "desc": "Your home IP address keeps changing, so nobody can find your server. Dynamic DNS fixes that with one memorable name. Here's how it works, in plain English.",
        "category": "Basics",
        "date": "2026-12-24",
        "read": 6,
        "excerpt": "Your ISP hands you a new IP address every so often, which breaks any attempt to reach your home server. Dynamic DNS keeps one name glued to whatever IP you have right now.",
        "body": "blog/what-is-dynamic-dns.html",
    },
    {
        "slug": "dynamic-dns-use-cases",
        "title": "10 things you can do with a dynamic DNS name",
        "desc": "From self-hosting Jellyfin to SSH-ing home and getting wildcard HTTPS, here are ten practical things a single free dynamic DNS name unlocks.",
        "category": "Ideas",
        "date": "2026-12-22",
        "read": 7,
        "excerpt": "One free name pointed at your home connection opens up a surprising amount: media servers, game servers, remote desktop, security cameras, a personal cloud, and more.",
        "body": "blog/dynamic-dns-use-cases.html",
    },
    {
        "slug": "duckdns-alternative",
        "title": "LoonDNS vs DuckDNS: a free, open-source alternative",
        "desc": "DuckDNS is great until you hit its limits. LoonDNS is a free, open-source alternative with unlimited names, wildcard & IPv6 records, dyndns2 for routers, and Let's Encrypt DNS-01.",
        "category": "Comparisons",
        "date": "2026-12-18",
        "read": 6,
        "excerpt": "People love DuckDNS — until they want more than five names, a wildcard record, or a provider they can self-host. Here's how LoonDNS compares, feature by feature.",
        "body": "blog/duckdns-alternative.html",
    },
    {
        "slug": "wildcard-letsencrypt-dynamic-ip",
        "title": "Wildcard HTTPS at home with Let's Encrypt DNS-01",
        "desc": "Get a real, trusted wildcard TLS certificate for your home server on a dynamic IP — no open port 80 — using Let's Encrypt DNS-01 and a LoonDNS TXT record.",
        "category": "Guides",
        "date": "2026-12-15",
        "read": 8,
        "excerpt": "You can get a browser-trusted *.yourname.loondns.com certificate for everything you self-host, even behind a firewall with no inbound ports, using the DNS-01 challenge.",
        "body": "blog/wildcard-letsencrypt-dynamic-ip.html",
    },
    {
        "slug": "how-loondns-works",
        "title": "How LoonDNS works under the hood",
        "desc": "A look at the LoonDNS architecture: an authoritative DNS server that answers straight from the database, two independent nameservers, and sub-second updates.",
        "category": "Behind the scenes",
        "date": "2026-12-10",
        "read": 7,
        "excerpt": "No PowerDNS, no zone files, no reload. LoonDNS runs its own authoritative DNS server that answers queries directly from the app database, across two independent nameservers.",
        "body": "blog/how-loondns-works.html",
    },
    {
        "slug": "home-assistant",
        "title": "Dynamic DNS for Home Assistant",
        "desc": "Free dynamic DNS for Home Assistant remote access — keep a name pointed at your home IP and get HTTPS with Let's Encrypt. Works via a rest_command or any dyndns2 client.",
        "category": "Devices",
        "date": "2026-12-05",
        "read": 4,
        "excerpt": "Reach Home Assistant from anywhere with a stable name and real HTTPS — set up in a few minutes with a rest_command or your router's built-in updater.",
        "body": "blog/home-assistant.html",
    },
    {
        "slug": "synology",
        "title": "Dynamic DNS for a Synology NAS",
        "desc": "Set up free dynamic DNS on a Synology NAS with a custom DDNS provider so your NAS stays reachable at a fixed name behind a changing IP.",
        "category": "Devices",
        "date": "2026-12-03",
        "read": 4,
        "excerpt": "DSM lets you add a custom DDNS provider in a couple of fields. Point your Synology NAS at a free LoonDNS name and it stays reachable as your IP changes.",
        "body": "blog/synology.html",
    },
    {
        "slug": "pfsense-opnsense",
        "title": "Dynamic DNS for pfSense and OPNsense",
        "desc": "Configure free dynamic DNS on pfSense or OPNsense with a custom / dyndns2 provider to keep your firewall's WAN name current automatically.",
        "category": "Devices",
        "date": "2026-12-01",
        "read": 4,
        "excerpt": "Run your DDNS updates straight from the firewall. Both pfSense and OPNsense can keep a LoonDNS name pointed at your current WAN IP, no extra client needed.",
        "body": "blog/pfsense-opnsense.html",
    },
]

_BY_SLUG = {p["slug"]: p for p in POSTS}


def _post(slug: str) -> dict | None:
    return _BY_SLUG.get(slug)


def _related(slug: str, n: int = 3) -> list[dict]:
    cur = _BY_SLUG.get(slug)
    if not cur:
        return []
    same = [p for p in POSTS if p["slug"] != slug and p["category"] == cur["category"]]
    rest = [p for p in POSTS if p["slug"] != slug and p not in same]
    return (same + rest)[:n]


def _visible_comments(session: Session, slug: str) -> list[Comment]:
    return (
        session.query(Comment)
        .filter(Comment.post_slug == slug, Comment.hidden.is_(False))
        .order_by(Comment.created_at.asc())
        .all()
    )


@router.get("/blog")
def blog_alias():
    return RedirectResponse("/guides", status_code=301)


@router.get("/guides")
def blog_index(request: Request, session: Session = Depends(get_session)):
    user = current_user(request, session)
    # comment counts per post (one cheap query)
    counts: dict[str, int] = {}
    for slug, in session.query(Comment.post_slug).filter(Comment.hidden.is_(False)).all():
        counts[slug] = counts.get(slug, 0) + 1
    return templates.TemplateResponse(
        request, "blog_index.html",
        _ctx(request, user=user, posts=POSTS, counts=counts),
    )


@router.get("/guides/feed.xml")
def blog_feed():
    settings = get_settings()
    base = settings.public_url
    items = []
    for p in POSTS:
        d = dt.datetime.fromisoformat(p["date"]).replace(tzinfo=dt.timezone.utc)
        pub = email.utils.format_datetime(d)
        url = f"{base}/guides/{p['slug']}"
        items.append(
            f"""  <item>
    <title>{_x(p['title'])}</title>
    <link>{url}</link>
    <guid isPermaLink="true">{url}</guid>
    <category>{_x(p['category'])}</category>
    <pubDate>{pub}</pubDate>
    <description>{_x(p['desc'])}</description>
  </item>"""
        )
    now = email.utils.format_datetime(dt.datetime.now(dt.timezone.utc))
    xml = f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
<channel>
  <title>LoonDNS Blog</title>
  <link>{base}/guides</link>
  <description>Guides and explainers on dynamic DNS, self-hosting and LoonDNS.</description>
  <language>en</language>
  <lastBuildDate>{now}</lastBuildDate>
{chr(10).join(items)}
</channel>
</rss>
"""
    return Response(content=xml, media_type="application/rss+xml")


@router.get("/guides/{slug}")
def blog_post(slug: str, request: Request, session: Session = Depends(get_session)):
    post = _post(slug)
    if post is None:
        return RedirectResponse("/guides", status_code=302)
    user = current_user(request, session)
    comments = _visible_comments(session, slug)
    base = get_settings().public_url
    url = f"{base}/guides/{slug}"
    jsonld = json.dumps({
        "@context": "https://schema.org",
        "@type": "BlogPosting",
        "headline": post["title"],
        "description": post["desc"],
        "datePublished": post["date"],
        "dateModified": post["date"],
        "author": {"@type": "Organization", "name": "LoonDNS", "url": base},
        "publisher": {
            "@type": "Organization", "name": "LoonDNS",
            "logo": {"@type": "ImageObject", "url": f"{base}/static/og-image.png"},
        },
        "image": f"{base}/static/og/{slug}.png",
        "mainEntityOfPage": {"@type": "WebPage", "@id": url},
    })
    return templates.TemplateResponse(
        request, "post.html",
        _ctx(request, user=user, post=post, comments=comments, related=_related(slug), jsonld=jsonld),
    )


@router.post("/guides/{slug}/comments")
def create_comment(
    slug: str,
    request: Request,
    author: str = Form(""),
    body: str = Form(""),
    website: str = Form(""),   # honeypot — real users never see/fill this
    session: Session = Depends(get_session),
):
    post = _post(slug)
    if post is None:
        return RedirectResponse("/guides", status_code=302)
    settings = get_settings()
    back = RedirectResponse(f"/guides/{slug}#comments", status_code=302)

    if not settings.comments_enabled:
        flash(request, "Comments are closed right now.", "error")
        return back
    # Honeypot: a bot fills every field. Pretend success, store nothing.
    if website.strip():
        return back

    ip = client_ip(request)
    if not rate_limiter.check(f"comment:{ip}", settings.comments_per_hour_per_ip, 3600.0):
        flash(request, "You're commenting too fast — please try again later.", "error")
        return back

    author = (author or "").strip()[:40] or "Anonymous"
    body = (body or "").strip()
    if not body:
        flash(request, "Your comment was empty.", "error")
        return back
    if len(body) > settings.comment_max_len:
        flash(request, f"Comment too long (max {settings.comment_max_len} characters).", "error")
        return back
    if (body.lower().count("http://") + body.lower().count("https://")) > 2:
        flash(request, "Too many links — please keep comments to at most two links.", "error")
        return back

    session.add(Comment(post_slug=slug, author=author, body=body, ip=ip))
    session.commit()
    flash(request, "Thanks — your comment is posted.")
    return back


def _x(s: str) -> str:
    return (
        s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    )
