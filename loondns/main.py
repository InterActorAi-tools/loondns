"""Process entrypoints.

    python -m loondns all    # DNS + web in one process (simplest deploy)
    python -m loondns web    # web/API only
    python -m loondns dns    # authoritative DNS only

In production you may prefer two systemd units (web + dns) so the DNS listener
can hold port 53 while the web app runs behind Caddy. Both work.
"""
from __future__ import annotations

import logging
import sys

import uvicorn

from .config import get_settings
from .db import init_db
from .dnsserver import build_servers, serve_forever

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("loondns")


def run_web() -> None:
    settings = get_settings()
    init_db()
    uvicorn.run("loondns.app:app", host=settings.web_host, port=settings.web_port, log_level="info")


def run_dns() -> None:
    init_db()
    serve_forever()


def run_all() -> None:
    settings = get_settings()
    init_db()
    dns_servers = build_servers()
    for s in dns_servers:
        s.start_thread()
    log.info("DNS listening on %s:%s (zone %s)", settings.dns_host, settings.dns_port, settings.base_domain)
    try:
        uvicorn.run("loondns.app:app", host=settings.web_host, port=settings.web_port, log_level="info")
    finally:
        for s in dns_servers:
            s.stop()


def main(argv: list[str] | None = None) -> None:
    argv = argv if argv is not None else sys.argv[1:]
    mode = argv[0] if argv else "all"
    if mode == "web":
        run_web()
    elif mode == "dns":
        run_dns()
    elif mode == "all":
        run_all()
    else:
        print(__doc__)
        sys.exit(2)


if __name__ == "__main__":
    main()
