"""LoonDNS management CLI — bootstrap and operate without the web login.

Useful as a break-glass admin path (before/independent of OAuth) and for
scripting. Run it inside the app container:

    docker compose exec loondns python -m loondns.manage <command> ...

Commands:
    createuser <username> [--admin] [--email E]
    token <username> [--host LABEL] [--name NAME]      # prints the secret once
    host <username> <label> [--ip IP]                  # create a name
    setip <label> <ip>                                 # set A/AAAA
    settxt <label> <value>                             # set _acme-challenge TXT
    disable <label> [--reason R] / enable <label>
    admin <username> [--revoke]                         # grant/revoke admin
    list [users|hosts|tokens]
"""
from __future__ import annotations

import argparse
import sys

from .abuse import ValidationError
from .db import init_db, session_scope
from .models import Host, Token, User
from .services import (
    create_host,
    fqdn,
    get_or_create_user,
    issue_token,
    set_address,
    set_txt,
    touch_host,
)


def _find_user(session, username: str) -> User:
    user = session.query(User).filter(User.username == username.lower()).one_or_none()
    if user is None:
        sys.exit(f"error: no such user '{username}'")
    return user


def _find_host(session, label: str) -> Host:
    host = session.query(Host).filter(Host.name == label.lower()).one_or_none()
    if host is None:
        sys.exit(f"error: no such name '{label}'")
    return host


def cmd_createuser(args) -> None:
    with session_scope() as s:
        user = get_or_create_user(s, provider="cli", provider_id="", username=args.username.lower(), email=args.email)
        if args.admin:
            user.is_admin = True
        print(f"user: {user.username}  admin={user.is_admin}")


def cmd_token(args) -> None:
    with session_scope() as s:
        user = _find_user(s, args.username)
        host = _find_host(s, args.host) if args.host else None
        if host and host.owner_id != user.id:
            sys.exit("error: host not owned by that user")
        _, secret = issue_token(s, user, host=host, name=args.name)
        scope = fqdn(host.name) if host else "account-wide"
        print(f"token ({scope}) — store it now, not shown again:\n{secret}")


def cmd_host(args) -> None:
    with session_scope() as s:
        user = _find_user(s, args.username)
        try:
            host = create_host(s, user, args.label)
            if args.ip:
                set_address(s, host, args.ip)
                touch_host(s, host, "")
        except ValidationError as e:
            sys.exit(f"error: {e}")
        print(f"created {fqdn(host.name)}" + (f" -> {args.ip}" if args.ip else ""))


def cmd_setip(args) -> None:
    with session_scope() as s:
        host = _find_host(s, args.label)
        try:
            rtype, changed = set_address(s, host, args.ip)
            touch_host(s, host, "")
        except ValidationError as e:
            sys.exit(f"error: {e}")
        print(f"{fqdn(host.name)} {rtype} -> {args.ip} ({'changed' if changed else 'nochg'})")


def cmd_settxt(args) -> None:
    with session_scope() as s:
        host = _find_host(s, args.label)
        try:
            changed = set_txt(s, host, args.value)
        except ValidationError as e:
            sys.exit(f"error: {e}")
        print(f"_acme-challenge.{fqdn(host.name)} TXT set ({'changed' if changed else 'nochg'})")


def cmd_disable(args) -> None:
    from . import dnscache

    with session_scope() as s:
        host = _find_host(s, args.label)
        host.disabled = True
        host.disabled_reason = args.reason
        dnscache.bump_generation()
        print(f"disabled {fqdn(host.name)}")


def cmd_enable(args) -> None:
    from . import dnscache

    with session_scope() as s:
        host = _find_host(s, args.label)
        host.disabled = False
        host.disabled_reason = ""
        dnscache.bump_generation()
        print(f"enabled {fqdn(host.name)}")


def cmd_admin(args) -> None:
    with session_scope() as s:
        user = _find_user(s, args.username)
        user.is_admin = not args.revoke
        print(f"{user.username} admin={user.is_admin}")


def cmd_scan(args) -> None:
    """Check where active names point against Google Safe Browsing; flag matches."""
    from .config import get_settings
    from .models import AbuseFlag
    from .safebrowsing import check_urls

    settings = get_settings()
    if not settings.safebrowsing_api_key:
        print("no LOONDNS_SAFEBROWSING_API_KEY set — nothing to scan")
        return

    with session_scope() as s:
        hosts = s.query(Host).filter(Host.disabled.is_(False)).all()
        url_to_host: dict[str, str] = {}
        for h in hosts:
            if any(r.rtype in ("A", "AAAA") for r in h.records):
                for scheme in ("http://", "https://"):
                    url_to_host[f"{scheme}{h.name}.{settings.base_domain}/"] = h.name

        matches = check_urls(list(url_to_host))
        new = 0
        for url, threat in matches.items():
            host = url_to_host.get(url)
            if not host:
                continue
            dup = (
                s.query(AbuseFlag)
                .filter(AbuseFlag.host == host, AbuseFlag.threat == threat, AbuseFlag.resolved.is_(False))
                .first()
            )
            if dup is None:
                s.add(AbuseFlag(host=host, source="safebrowsing", threat=threat, detail=url[:255]))
                new += 1
        print(f"scanned {len(url_to_host)} urls across {len(hosts)} hosts — {len(matches)} matches, {new} new flags")


def cmd_list(args) -> None:
    with session_scope() as s:
        if args.what == "users":
            for u in s.query(User).order_by(User.username):
                print(f"{u.username:24} admin={u.is_admin} banned={u.is_banned} provider={u.provider}")
        elif args.what == "tokens":
            for t in s.query(Token).order_by(Token.owner_id):
                print(f"#{t.id} owner={t.owner.username} host={t.host.name if t.host else '*'} name={t.name}")
        elif args.what == "flags":
            from .models import AbuseFlag

            for f in s.query(AbuseFlag).filter(AbuseFlag.resolved.is_(False)).order_by(AbuseFlag.id.desc()):
                print(f"#{f.id} {f.host:24} {f.threat:20} {f.detail}")
        else:  # hosts
            for h in s.query(Host).order_by(Host.name):
                recs = ", ".join(f"{r.rtype}:{r.content}" for r in h.records) or "-"
                flag = " [disabled]" if h.disabled else ""
                print(f"{fqdn(h.name):32} {h.owner.username:16} {recs}{flag}")


def main(argv: list[str] | None = None) -> None:
    init_db()
    p = argparse.ArgumentParser(prog="loondns.manage", description="LoonDNS admin CLI")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("createuser"); a.add_argument("username"); a.add_argument("--admin", action="store_true"); a.add_argument("--email", default=""); a.set_defaults(fn=cmd_createuser)
    a = sub.add_parser("token"); a.add_argument("username"); a.add_argument("--host", default=""); a.add_argument("--name", default="cli"); a.set_defaults(fn=cmd_token)
    a = sub.add_parser("host"); a.add_argument("username"); a.add_argument("label"); a.add_argument("--ip", default=""); a.set_defaults(fn=cmd_host)
    a = sub.add_parser("setip"); a.add_argument("label"); a.add_argument("ip"); a.set_defaults(fn=cmd_setip)
    a = sub.add_parser("settxt"); a.add_argument("label"); a.add_argument("value"); a.set_defaults(fn=cmd_settxt)
    a = sub.add_parser("disable"); a.add_argument("label"); a.add_argument("--reason", default="cli"); a.set_defaults(fn=cmd_disable)
    a = sub.add_parser("enable"); a.add_argument("label"); a.set_defaults(fn=cmd_enable)
    a = sub.add_parser("admin"); a.add_argument("username"); a.add_argument("--revoke", action="store_true"); a.set_defaults(fn=cmd_admin)
    a = sub.add_parser("list"); a.add_argument("what", nargs="?", choices=["users", "hosts", "tokens", "flags"], default="hosts"); a.set_defaults(fn=cmd_list)
    a = sub.add_parser("scan"); a.set_defaults(fn=cmd_scan)

    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
