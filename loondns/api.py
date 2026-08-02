"""Machine-facing update protocols.

Three ways to update a record, so existing tooling Just Works:

1. DuckDNS-compatible   GET /update?domains=&token=&ip=&txt=&clear=
2. dyndns2 (routers,    GET /nic/update?hostname=&myip=   (HTTP Basic or ?token=)
   ddclient, OPNsense)
3. REST + Bearer token  /api/v1/*   (JSON)
"""
from __future__ import annotations

import base64

from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy.orm import Session

from .abuse import ValidationError, rate_limiter
from .config import get_settings
from .db import get_session
from .models import Host, Token
from .services import (
    authorize,
    clear_txt,
    create_host,
    fqdn,
    resolve_token,
    set_address,
    set_txt,
    touch_host,
)

router = APIRouter()


def client_ip(request: Request) -> str:
    """Best-effort source IP. Honors a single X-Forwarded-For hop for reverse
    proxies (Caddy/nginx). Behind an untrusted network, pin your proxy and
    strip client-supplied XFF at the edge."""
    xff = request.headers.get("x-forwarded-for")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else ""


def _auto_ips(request: Request) -> tuple[str | None, str | None]:
    ip = client_ip(request)
    if ":" in ip:
        return None, ip
    if ip:
        return ip, None
    return None, None


# --------------------------------------------------------------------------
# DuckDNS-compatible
# --------------------------------------------------------------------------

@router.get("/update", response_class=PlainTextResponse)
def duckdns_update(request: Request, session: Session = Depends(get_session)):
    q = request.query_params
    secret = q.get("token", "")
    domains = [d.strip().lower() for d in q.get("domains", "").split(",") if d.strip()]
    verbose = q.get("verbose", "").lower() in {"1", "true", "yes"}
    do_clear = q.get("clear", "").lower() in {"1", "true", "yes"}
    txt = q.get("txt")

    token = resolve_token(session, secret)
    if token is None or not domains:
        session.commit()
        return PlainTextResponse("KO", status_code=200)

    changed_any = False
    last_ip = ""
    for label in domains:
        # DuckDNS accepts either the bare label or the full fqdn.
        label = label.split(".")[0]
        host = session.query(Host).filter(Host.name == label).one_or_none()
        if host is None or not authorize(session, token, host):
            session.commit()
            return PlainTextResponse("KO", status_code=200)

        if not rate_limiter.check(f"upd:{host.id}", get_settings().updates_per_minute, 60):
            session.commit()
            return PlainTextResponse("KO", status_code=200)

        try:
            if txt is not None:
                changed_any |= (clear_txt(session, host) if do_clear else set_txt(session, host, txt))
            else:
                ip4 = q.get("ip")
                ip6 = q.get("ipv6")
                if ip4 is None and ip6 is None and not do_clear:
                    ip4, ip6 = _auto_ips(request)
                if do_clear:
                    from .services import _set_single

                    changed_any |= _set_single(session, host, "@", "A", None, 0)
                    changed_any |= _set_single(session, host, "@", "AAAA", None, 0)
                else:
                    for ip in (ip4, ip6):
                        if ip:
                            _, ch = set_address(session, host, ip)
                            changed_any |= ch
                            last_ip = ip
        except ValidationError:
            session.commit()
            return PlainTextResponse("KO", status_code=200)

        touch_host(session, host, client_ip(request))

    session.commit()
    if verbose:
        state = "UPDATED" if changed_any else "NOCHANGE"
        return PlainTextResponse(f"OK\n{last_ip}\n{state}")
    return PlainTextResponse("OK")


# --------------------------------------------------------------------------
# dyndns2  (the de-facto router/ddclient protocol)
# --------------------------------------------------------------------------

def _basic_auth_token(authorization: str | None) -> str | None:
    if not authorization or not authorization.lower().startswith("basic "):
        return None
    try:
        raw = base64.b64decode(authorization.split(" ", 1)[1]).decode("utf-8", "replace")
    except Exception:
        return None
    # dyndns2 sends username:password; the password is our token.
    _, _, password = raw.partition(":")
    return password or None


@router.get("/nic/update", response_class=PlainTextResponse)
def dyndns2_update(
    request: Request,
    session: Session = Depends(get_session),
    authorization: str | None = Header(default=None),
):
    q = request.query_params
    secret = q.get("token") or _basic_auth_token(authorization) or ""
    token = resolve_token(session, secret)
    if token is None:
        session.commit()
        return PlainTextResponse("badauth")

    hostname = (q.get("hostname") or "").strip().lower()
    if not hostname:
        session.commit()
        return PlainTextResponse("notfqdn")
    label = hostname.split(".")[0]

    host = session.query(Host).filter(Host.name == label).one_or_none()
    if host is None or not authorize(session, token, host):
        session.commit()
        return PlainTextResponse("nohost")

    if not rate_limiter.check(f"upd:{host.id}", get_settings().updates_per_minute, 60):
        session.commit()
        return PlainTextResponse("abuse")

    myip = q.get("myip", "")
    ips = [p.strip() for p in myip.split(",") if p.strip()] if myip else []
    if not ips:
        ip4, ip6 = _auto_ips(request)
        ips = [ip for ip in (ip4, ip6) if ip]

    changed = False
    shown = ""
    try:
        for ip in ips:
            _, ch = set_address(session, host, ip)
            changed |= ch
            shown = ip
    except ValidationError:
        session.commit()
        return PlainTextResponse("911")

    touch_host(session, host, client_ip(request))
    session.commit()
    return PlainTextResponse(f"{'good' if changed else 'nochg'} {shown}".strip())


# --------------------------------------------------------------------------
# REST API (Bearer token)
# --------------------------------------------------------------------------

def bearer_token(session: Session, authorization: str | None) -> Token | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer" or not value:
        return None
    return resolve_token(session, value.strip())


@router.get("/api/v1/whoami")
def whoami(session: Session = Depends(get_session), authorization: str | None = Header(default=None)):
    token = bearer_token(session, authorization)
    session.commit()
    if token is None:
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    u = token.owner
    return {"username": u.username, "is_admin": u.is_admin, "token_scope": token.host.name if token.host else "account"}


@router.get("/api/v1/hosts")
def list_hosts(session: Session = Depends(get_session), authorization: str | None = Header(default=None)):
    token = bearer_token(session, authorization)
    if token is None:
        session.commit()
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    hosts = session.query(Host).filter(Host.owner_id == token.owner_id).all()
    scope = None if token.host_id is None else token.host_id
    out = []
    for h in hosts:
        if scope is not None and h.id != scope:
            continue
        out.append(
            {
                "name": h.name,
                "fqdn": fqdn(h.name),
                "disabled": h.disabled,
                "records": [{"sub": r.sub, "type": r.rtype, "content": r.content, "ttl": r.ttl} for r in h.records],
                "updated_at": h.updated_at.isoformat() if h.updated_at else None,
            }
        )
    session.commit()
    return {"hosts": out}


@router.post("/api/v1/hosts")
async def create_host_api(
    request: Request,
    session: Session = Depends(get_session),
    authorization: str | None = Header(default=None),
):
    token = bearer_token(session, authorization)
    if token is None or token.host_id is not None:
        session.commit()
        return JSONResponse({"error": "account-scoped token required"}, status_code=401)
    body = await _json(request)
    try:
        host = create_host(session, token.owner, body.get("name", ""), ip=client_ip(request))
    except ValidationError as e:
        session.commit()
        return JSONResponse({"error": str(e)}, status_code=400)
    session.commit()
    return {"name": host.name, "fqdn": fqdn(host.name)}


@router.put("/api/v1/hosts/{label}/ip")
async def set_ip_api(
    label: str,
    request: Request,
    session: Session = Depends(get_session),
    authorization: str | None = Header(default=None),
):
    token = bearer_token(session, authorization)
    if token is None:
        session.commit()
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    host = session.query(Host).filter(Host.name == label.lower()).one_or_none()
    if host is None or not authorize(session, token, host):
        session.commit()
        return JSONResponse({"error": "not found"}, status_code=404)
    body = await _json(request)
    ip = body.get("ip") or client_ip(request)
    try:
        rtype, changed = set_address(session, host, ip)
    except ValidationError as e:
        session.commit()
        return JSONResponse({"error": str(e)}, status_code=400)
    touch_host(session, host, client_ip(request))
    session.commit()
    return {"name": host.name, "type": rtype, "ip": ip, "changed": changed}


@router.put("/api/v1/hosts/{label}/txt")
async def set_txt_api(
    label: str,
    request: Request,
    session: Session = Depends(get_session),
    authorization: str | None = Header(default=None),
):
    token = bearer_token(session, authorization)
    if token is None:
        session.commit()
        return JSONResponse({"error": "unauthorized"}, status_code=401)
    host = session.query(Host).filter(Host.name == label.lower()).one_or_none()
    if host is None or not authorize(session, token, host):
        session.commit()
        return JSONResponse({"error": "not found"}, status_code=404)
    body = await _json(request)
    value = body.get("value")
    try:
        changed = clear_txt(session, host) if value in (None, "") else set_txt(session, host, value)
    except ValidationError as e:
        session.commit()
        return JSONResponse({"error": str(e)}, status_code=400)
    touch_host(session, host, client_ip(request))
    session.commit()
    return {"name": host.name, "changed": changed}


async def _json(request: Request) -> dict:
    try:
        data = await request.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}
