"""Admin panel: the abuse-response console.

The whole point of a public ddns service surviving is fast takedowns, so this
is deliberately blunt: one click to disable a name, one to ban an account.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy.orm import Session

from . import dnscache
from .auth import current_user
from .db import get_session
from .models import AbuseFlag, AuditEvent, Comment, Host, User
from .services import log_event
from .web import flash, templates, _ctx

router = APIRouter(prefix="/admin")


def _require_admin(request: Request, session: Session) -> User | None:
    user = current_user(request, session)
    if user is None or not user.is_admin:
        return None
    return user


@router.get("", response_class=HTMLResponse)
def admin_home(request: Request, q: str = "", session: Session = Depends(get_session)):
    admin = _require_admin(request, session)
    if admin is None:
        return RedirectResponse("/", status_code=302)

    hosts_query = session.query(Host).order_by(Host.created_at.desc())
    if q.strip():
        like = f"%{q.strip().lower()}%"
        hosts_query = hosts_query.filter(Host.name.like(like))
    hosts = hosts_query.limit(200).all()
    users = session.query(User).order_by(User.created_at.desc()).limit(200).all()
    events = session.query(AuditEvent).order_by(AuditEvent.id.desc()).limit(100).all()
    flags = (
        session.query(AbuseFlag)
        .filter(AbuseFlag.resolved.is_(False))
        .order_by(AbuseFlag.id.desc())
        .limit(100)
        .all()
    )
    comments = session.query(Comment).order_by(Comment.id.desc()).limit(60).all()
    return templates.TemplateResponse(
        request,
        "admin.html",
        _ctx(request, user=admin, hosts=hosts, users=users, events=events, flags=flags,
             comments=comments, q=q),
    )


@router.post("/comments/{comment_id}/delete")
def delete_comment(comment_id: int, request: Request, session: Session = Depends(get_session)):
    admin = _require_admin(request, session)
    if admin is None:
        return RedirectResponse("/", status_code=302)
    c = session.get(Comment, comment_id)
    if c:
        slug = c.post_slug
        session.delete(c)
        log_event(session, user_id=admin.id, host="", action="admin.comment.delete", detail=slug)
        flash(request, "Comment deleted.")
    session.commit()
    return RedirectResponse("/admin#comments", status_code=302)


@router.post("/comments/{comment_id}/hide")
def hide_comment(comment_id: int, request: Request, session: Session = Depends(get_session)):
    admin = _require_admin(request, session)
    if admin is None:
        return RedirectResponse("/", status_code=302)
    c = session.get(Comment, comment_id)
    if c:
        c.hidden = not c.hidden
        log_event(session, user_id=admin.id, host="", action="admin.comment.hide",
                  detail=f"{c.post_slug}:{c.hidden}")
        flash(request, "Comment hidden." if c.hidden else "Comment shown.")
    session.commit()
    return RedirectResponse("/admin#comments", status_code=302)


@router.post("/flags/{flag_id}/dismiss")
def dismiss_flag(flag_id: int, request: Request, session: Session = Depends(get_session)):
    admin = _require_admin(request, session)
    if admin is None:
        return RedirectResponse("/", status_code=302)
    flag = session.get(AbuseFlag, flag_id)
    if flag:
        flag.resolved = True
        log_event(session, user_id=admin.id, host=flag.host, action="admin.flag.dismiss", detail=flag.threat)
        flash(request, f"Dismissed flag for {flag.host}.")
    session.commit()
    return RedirectResponse("/admin", status_code=302)


@router.post("/hosts/{label}/disable")
def disable_host(label: str, request: Request, reason: str = Form("abuse"), session: Session = Depends(get_session)):
    admin = _require_admin(request, session)
    if admin is None:
        return RedirectResponse("/", status_code=302)
    host = session.query(Host).filter(Host.name == label.lower()).one_or_none()
    if host:
        host.disabled = True
        host.disabled_reason = reason[:255]
        dnscache.bump_generation()  # stop resolving immediately
        session.query(AbuseFlag).filter(
            AbuseFlag.host == host.name, AbuseFlag.resolved.is_(False)
        ).update({AbuseFlag.resolved: True})
        log_event(session, user_id=admin.id, host=host.name, action="admin.disable", detail=reason)
        flash(request, f"Disabled {host.name}.")
    session.commit()
    return RedirectResponse("/admin", status_code=302)


@router.post("/hosts/{label}/enable")
def enable_host(label: str, request: Request, session: Session = Depends(get_session)):
    admin = _require_admin(request, session)
    if admin is None:
        return RedirectResponse("/", status_code=302)
    host = session.query(Host).filter(Host.name == label.lower()).one_or_none()
    if host:
        host.disabled = False
        host.disabled_reason = ""
        dnscache.bump_generation()
        log_event(session, user_id=admin.id, host=host.name, action="admin.enable")
        flash(request, f"Enabled {host.name}.")
    session.commit()
    return RedirectResponse("/admin", status_code=302)


@router.post("/users/{user_id}/ban")
def ban_user(user_id: int, request: Request, session: Session = Depends(get_session)):
    admin = _require_admin(request, session)
    if admin is None:
        return RedirectResponse("/", status_code=302)
    user = session.get(User, user_id)
    if user and user.id != admin.id:
        user.is_banned = True
        for h in user.hosts:
            h.disabled = True
            h.disabled_reason = "account suspended"
        dnscache.bump_generation()
        log_event(session, user_id=admin.id, host="", action="admin.ban", detail=user.username)
        flash(request, f"Banned {user.username} and disabled their names.")
    session.commit()
    return RedirectResponse("/admin", status_code=302)


@router.post("/users/{user_id}/unban")
def unban_user(user_id: int, request: Request, session: Session = Depends(get_session)):
    admin = _require_admin(request, session)
    if admin is None:
        return RedirectResponse("/", status_code=302)
    user = session.get(User, user_id)
    if user:
        user.is_banned = False
        log_event(session, user_id=admin.id, host="", action="admin.unban", detail=user.username)
        flash(request, f"Unbanned {user.username}. (Names remain disabled until re-enabled.)")
    session.commit()
    return RedirectResponse("/admin", status_code=302)
