"""FastAPI application factory."""
from __future__ import annotations

import os

from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from .config import get_settings
from .db import init_db


def create_app() -> FastAPI:
    settings = get_settings()
    init_db()

    app = FastAPI(title="LoonDNS", docs_url="/api/docs", redoc_url=None)
    app.add_middleware(
        SessionMiddleware,
        secret_key=settings.secret_key,
        same_site="lax",
        https_only=settings.public_url.startswith("https"),
    )

    static_dir = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static")
    app.mount("/static", StaticFiles(directory=static_dir), name="static")

    # Routers: import here so the app is fully configured before wiring.
    from . import admin, api, auth, blog, ops, web

    app.include_router(api.router)      # /update, /nic/update, /api/v1/*
    app.include_router(auth.router)     # /login, /auth/*
    app.include_router(admin.router)    # /admin/*
    app.include_router(blog.router)     # /guides (blog) + comments + feed
    app.include_router(ops.router)      # /metrics, /terms, /abuse
    app.include_router(web.router)      # /  and dashboard forms (last: owns "/")

    @app.get("/healthz")
    def healthz():
        return {"ok": True, "zone": settings.base_domain}

    return app


app = create_app()
