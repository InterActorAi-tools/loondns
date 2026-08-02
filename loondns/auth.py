"""Human authentication: GitHub OAuth for production, dev-login for laptops.

Sessions are signed cookies (Starlette SessionMiddleware). We store only the
user id; everything else is looked up per request.
"""
from __future__ import annotations

import secrets

import httpx
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from .config import get_settings
from .db import get_session
from .models import User
from .services import get_or_create_user

router = APIRouter()


def current_user(request: Request, session: Session = Depends(get_session)) -> User | None:
    uid = request.session.get("uid")
    if not uid:
        return None
    return session.get(User, uid)


def require_user(request: Request, session: Session = Depends(get_session)) -> User | RedirectResponse:
    user = current_user(request, session)
    if user is None:
        return RedirectResponse("/login", status_code=302)
    return user


def _login(request: Request, user: User) -> None:
    request.session["uid"] = user.id
    request.session["uname"] = user.username


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    from .web import templates  # avoid circular import at module load

    settings = get_settings()
    return templates.TemplateResponse(
        request,
        "login.html",
        {"settings": settings, "user": None, "flashes": []},
    )


@router.post("/auth/dev")
def dev_login(request: Request, username: str = Form(...), session: Session = Depends(get_session)):
    """Passwordless local login. Guarded by LOONDNS_DEV_LOGIN — never on in prod."""
    settings = get_settings()
    if not settings.dev_login:
        return RedirectResponse("/login", status_code=302)
    from .abuse import ValidationError, validate_username

    try:
        uname = validate_username(username)
    except ValidationError:
        return RedirectResponse("/login?error=baduser", status_code=302)
    user = get_or_create_user(session, provider="dev", provider_id="", username=uname)
    if user.is_banned:
        session.commit()
        return RedirectResponse("/login?error=suspended", status_code=302)
    _login(request, user)
    session.commit()
    return RedirectResponse("/", status_code=302)


@router.get("/auth/github")
def github_start(request: Request):
    settings = get_settings()
    if not settings.github_enabled:
        return RedirectResponse("/login", status_code=302)
    state = secrets.token_urlsafe(16)
    request.session["oauth_state"] = state
    redirect_uri = f"{settings.public_url}/auth/github/callback"
    url = (
        "https://github.com/login/oauth/authorize"
        f"?client_id={settings.github_client_id}"
        f"&redirect_uri={redirect_uri}"
        f"&scope=read:user"
        f"&state={state}"
    )
    return RedirectResponse(url, status_code=302)


@router.get("/auth/github/callback")
def github_callback(request: Request, code: str = "", state: str = "", session: Session = Depends(get_session)):
    settings = get_settings()
    if not settings.github_enabled or not code or state != request.session.get("oauth_state"):
        return RedirectResponse("/login", status_code=302)

    with httpx.Client(timeout=10) as client:
        token_resp = client.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": settings.github_client_id,
                "client_secret": settings.github_client_secret,
                "code": code,
                "redirect_uri": f"{settings.public_url}/auth/github/callback",
            },
        )
        access_token = token_resp.json().get("access_token")
        if not access_token:
            return RedirectResponse("/login", status_code=302)
        gh = client.get(
            "https://api.github.com/user",
            headers={"Authorization": f"Bearer {access_token}", "Accept": "application/json"},
        ).json()

    username = (gh.get("login") or "").lower()
    if not username:
        return RedirectResponse("/login", status_code=302)
    user = get_or_create_user(
        session,
        provider="github",
        provider_id=str(gh.get("id", "")),
        username=username,
        email=gh.get("email") or "",
    )
    if user.is_banned:
        session.commit()
        return RedirectResponse("/login?error=suspended", status_code=302)
    _login(request, user)
    session.commit()
    return RedirectResponse("/", status_code=302)


@router.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/", status_code=302)
