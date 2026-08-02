"""Business logic shared by the web UI and the update APIs.

Keeping host/record/token mutation here (rather than in route handlers) means
the dashboard and the machine APIs enforce exactly the same rules.
"""
from __future__ import annotations

import datetime as dt

from sqlalchemy.orm import Session

from .abuse import (
    ValidationError,
    rate_limiter,
    validate_ip,
    validate_label,
    validate_txt,
)
from . import dnscache
from .config import Settings, get_settings
from .models import AuditEvent, Host, Record, Token, User

ACME_SUB = "_acme-challenge"


# --- audit ---------------------------------------------------------------

def log_event(
    session: Session,
    *,
    user_id: int | None,
    host: str,
    action: str,
    detail: str = "",
    ip: str = "",
) -> None:
    session.add(AuditEvent(user_id=user_id, host=host, action=action, detail=detail[:255], ip=ip))


# --- users ---------------------------------------------------------------

def get_or_create_user(session: Session, *, provider: str, provider_id: str, username: str, email: str = "") -> User:
    settings = get_settings()
    user = None
    if provider_id:
        user = (
            session.query(User)
            .filter(User.provider == provider, User.provider_id == provider_id)
            .one_or_none()
        )
    if user is None:
        user = session.query(User).filter(User.username == username).one_or_none()
    if user is None:
        user = User(provider=provider, provider_id=provider_id, username=username, email=email)
        user.is_admin = username.lower() in settings.admin_users
        session.add(user)
        session.flush()
        log_event(session, user_id=user.id, host="", action="user.create", detail=f"via {provider}")
    else:
        # keep admin flag in sync with config
        user.is_admin = user.is_admin or username.lower() in settings.admin_users
    return user


# --- hosts ---------------------------------------------------------------

def create_host(session: Session, user: User, raw_label: str, *, ip: str = "") -> Host:
    settings = get_settings()
    label = validate_label(raw_label)

    if user.is_banned:
        raise ValidationError("Account suspended.")

    if not rate_limiter.check(f"reg:{user.id}", settings.registrations_per_hour, 3600):
        raise ValidationError("Too many new names this hour. Try again later.")

    owned = session.query(Host).filter(Host.owner_id == user.id).count()
    if owned >= settings.max_hosts_per_user:
        raise ValidationError(f"You have reached the limit of {settings.max_hosts_per_user} names.")

    if session.query(Host).filter(Host.name == label).first() is not None:
        raise ValidationError("That name is already taken.")

    host = Host(name=label, owner_id=user.id)
    session.add(host)
    session.flush()
    dnscache.bump_generation()  # a cached NXDOMAIN for this label is now stale
    log_event(session, user_id=user.id, host=label, action="host.create", ip=ip)
    return host


def delete_host(session: Session, user: User, host: Host, *, ip: str = "") -> None:
    session.delete(host)
    dnscache.bump_generation()
    log_event(session, user_id=user.id, host=host.name, action="host.delete", ip=ip)


def fqdn(label: str, settings: Settings | None = None) -> str:
    settings = settings or get_settings()
    return f"{label}.{settings.base_domain}"


# --- records -------------------------------------------------------------

def _set_single(session: Session, host: Host, sub: str, rtype: str, content: str | None, ttl: int) -> bool:
    """Replace the (host, sub, rtype) record set with a single value, or clear it.

    Returns True if anything changed (and invalidates the DNS answer cache).
    """
    existing = (
        session.query(Record)
        .filter(Record.host_id == host.id, Record.sub == sub, Record.rtype == rtype)
        .all()
    )
    if content is None:
        if existing:
            for r in existing:
                session.delete(r)
            dnscache.bump_generation()
            return True
        return False

    if len(existing) == 1 and existing[0].content == content and existing[0].ttl == ttl:
        return False  # nochg

    for r in existing:
        session.delete(r)
    session.add(Record(host_id=host.id, sub=sub, rtype=rtype, content=content, ttl=ttl))
    dnscache.bump_generation()
    return True


def set_address(session: Session, host: Host, ip: str, *, ttl: int | None = None) -> tuple[str, bool]:
    """Set an A or AAAA record, auto-detecting family. Returns (rtype, changed)."""
    settings = get_settings()
    ttl = ttl or settings.default_ttl
    family = "6" if ":" in ip else "4"
    canonical = validate_ip(ip, family)
    rtype = "AAAA" if family == "6" else "A"
    changed = _set_single(session, host, "@", rtype, canonical, ttl)
    return rtype, changed


def set_txt(session: Session, host: Host, value: str, *, sub: str = ACME_SUB, ttl: int | None = None) -> bool:
    settings = get_settings()
    ttl = ttl or settings.default_ttl
    value = validate_txt(value)
    return _set_single(session, host, sub, "TXT", value, ttl)


def clear_txt(session: Session, host: Host, *, sub: str = ACME_SUB) -> bool:
    return _set_single(session, host, sub, "TXT", None, get_settings().default_ttl)


def touch_host(session: Session, host: Host, ip: str) -> None:
    host.updated_at = dt.datetime.now(dt.timezone.utc)
    if ip:
        host.last_update_ip = ip


# --- tokens --------------------------------------------------------------

def issue_token(session: Session, user: User, *, host: Host | None = None, name: str = "default") -> tuple[Token, str]:
    secret = Token.new_secret()
    token = Token(
        owner_id=user.id,
        host_id=host.id if host else None,
        name=name[:64] or "default",
        token_hash=Token.hash_secret(secret),
    )
    session.add(token)
    session.flush()
    log_event(session, user_id=user.id, host=host.name if host else "", action="token.create", detail=name)
    return token, secret


def resolve_token(session: Session, secret: str) -> Token | None:
    if not secret:
        return None
    token = session.query(Token).filter(Token.token_hash == Token.hash_secret(secret)).one_or_none()
    if token is None:
        return None
    token.last_used_at = dt.datetime.now(dt.timezone.utc)
    return token


def authorize(session: Session, token: Token, host: Host) -> bool:
    """Can this token modify this host?"""
    if token.owner_id != host.owner_id:
        return False
    if token.host_id is not None and token.host_id != host.id:
        return False
    if host.owner.is_banned or host.disabled:
        return False
    return True
