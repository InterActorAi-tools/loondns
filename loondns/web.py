"""The human-facing dashboard: create names, set IPs/TXT, manage tokens."""
from __future__ import annotations

import os

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from .abuse import ValidationError
from .auth import current_user
from .config import get_settings
from .db import get_session
from .models import Host, Token
from .services import (
    clear_txt,
    create_host,
    delete_host,
    fqdn,
    issue_token,
    set_address,
    set_txt,
    touch_host,
)

_TEMPLATE_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
templates = Jinja2Templates(directory=_TEMPLATE_DIR)
templates.env.globals["fqdn"] = fqdn

# Cache-bust static assets off the stylesheet's mtime so a new deploy
# (rebuilt image = fresh mtime) always serves the current CSS/JS.
try:
    _css_path = os.path.join(os.path.dirname(_TEMPLATE_DIR), "static", "style.css")
    templates.env.globals["asset_v"] = str(int(os.path.getmtime(_css_path)))
except OSError:
    templates.env.globals["asset_v"] = "1"

router = APIRouter()


def flash(request: Request, message: str, kind: str = "ok") -> None:
    # Reassign the key (not just .append) so Starlette's Session marks itself
    # modified and actually re-saves the cookie — an in-place append does not.
    flashes = request.session.get("_flashes", [])
    flashes.append({"kind": kind, "message": message})
    request.session["_flashes"] = flashes


def pop_flashes(request: Request) -> list[dict]:
    flashes = request.session.pop("_flashes", [])
    return flashes


def _ctx(request: Request, **extra) -> dict:
    base = {
        "request": request,
        "settings": get_settings(),
        "flashes": pop_flashes(request),
    }
    base.update(extra)
    return base


@router.get("/", response_class=HTMLResponse)
def home(request: Request, session: Session = Depends(get_session)):
    user = current_user(request, session)
    if user is None:
        return templates.TemplateResponse(request, "landing.html", _ctx(request, user=None))
    hosts = (
        session.query(Host)
        .filter(Host.owner_id == user.id)
        .order_by(Host.name)
        .all()
    )
    account_tokens = (
        session.query(Token)
        .filter(Token.owner_id == user.id, Token.host_id.is_(None))
        .all()
    )
    new_secret = request.session.pop("_new_secret", None)
    return templates.TemplateResponse(
        request,
        "dashboard.html",
        _ctx(request, user=user, hosts=hosts, account_tokens=account_tokens, new_secret=new_secret),
    )


@router.post("/hosts")
def create_host_form(
    request: Request,
    name: str = Form(...),
    ip: str = Form(""),
    session: Session = Depends(get_session),
):
    user = current_user(request, session)
    if user is None:
        return RedirectResponse("/login", status_code=302)
    try:
        host = create_host(session, user, name)
        if ip.strip():
            set_address(session, host, ip.strip())
            touch_host(session, host, "")
        # Auto-issue a host-scoped token so the name is usable immediately.
        _, secret = issue_token(session, user, host=host, name="auto")
        request.session["_new_secret"] = {"host": host.name, "secret": secret}
        flash(request, f"Created {fqdn(host.name)}.")
    except ValidationError as e:
        flash(request, str(e), "error")
    session.commit()
    return RedirectResponse("/", status_code=302)


def _owned_host(session: Session, user, label: str) -> Host | None:
    host = session.query(Host).filter(Host.name == label.lower()).one_or_none()
    if host is None or host.owner_id != user.id:
        return None
    return host


@router.post("/hosts/{label}/ip")
def set_ip_form(label: str, request: Request, ip: str = Form(...), session: Session = Depends(get_session)):
    user = current_user(request, session)
    if user is None:
        return RedirectResponse("/login", status_code=302)
    host = _owned_host(session, user, label)
    if host is None:
        flash(request, "No such name.", "error")
    else:
        try:
            rtype, changed = set_address(session, host, ip.strip())
            touch_host(session, host, "")
            flash(request, f"{rtype} record {'updated' if changed else 'unchanged'} for {fqdn(host.name)}.")
        except ValidationError as e:
            flash(request, str(e), "error")
    session.commit()
    return RedirectResponse("/", status_code=302)


@router.post("/hosts/{label}/txt")
def set_txt_form(label: str, request: Request, value: str = Form(""), session: Session = Depends(get_session)):
    user = current_user(request, session)
    if user is None:
        return RedirectResponse("/login", status_code=302)
    host = _owned_host(session, user, label)
    if host is None:
        flash(request, "No such name.", "error")
    else:
        try:
            if value.strip():
                set_txt(session, host, value.strip())
                flash(request, f"ACME TXT set for {fqdn(host.name)}.")
            else:
                clear_txt(session, host)
                flash(request, f"ACME TXT cleared for {fqdn(host.name)}.")
        except ValidationError as e:
            flash(request, str(e), "error")
    session.commit()
    return RedirectResponse("/", status_code=302)


@router.post("/hosts/{label}/delete")
def delete_host_form(label: str, request: Request, session: Session = Depends(get_session)):
    user = current_user(request, session)
    if user is None:
        return RedirectResponse("/login", status_code=302)
    host = _owned_host(session, user, label)
    if host is None:
        flash(request, "No such name.", "error")
    else:
        delete_host(session, user, host)
        flash(request, f"Deleted {fqdn(label)}.")
    session.commit()
    return RedirectResponse("/", status_code=302)


@router.post("/hosts/{label}/tokens")
def issue_host_token(label: str, request: Request, name: str = Form("token"), session: Session = Depends(get_session)):
    user = current_user(request, session)
    if user is None:
        return RedirectResponse("/login", status_code=302)
    host = _owned_host(session, user, label)
    if host is None:
        flash(request, "No such name.", "error")
    else:
        _, secret = issue_token(session, user, host=host, name=name)
        request.session["_new_secret"] = {"host": host.name, "secret": secret}
        flash(request, "New token issued — copy it now, it won't be shown again.")
    session.commit()
    return RedirectResponse("/", status_code=302)


@router.post("/tokens")
def issue_account_token(request: Request, name: str = Form("account"), session: Session = Depends(get_session)):
    user = current_user(request, session)
    if user is None:
        return RedirectResponse("/login", status_code=302)
    _, secret = issue_token(session, user, host=None, name=name)
    request.session["_new_secret"] = {"host": None, "secret": secret}
    flash(request, "New account token issued — copy it now, it won't be shown again.")
    session.commit()
    return RedirectResponse("/", status_code=302)


@router.post("/tokens/{token_id}/delete")
def delete_token(token_id: int, request: Request, session: Session = Depends(get_session)):
    user = current_user(request, session)
    if user is None:
        return RedirectResponse("/login", status_code=302)
    token = session.get(Token, token_id)
    if token and token.owner_id == user.id:
        session.delete(token)
        flash(request, "Token revoked.")
    session.commit()
    return RedirectResponse("/", status_code=302)
