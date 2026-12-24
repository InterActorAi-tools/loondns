"""Runtime configuration, loaded from environment variables.

Everything has a sensible local-dev default so the whole stack runs on a
laptop with zero setup. Override via env (or a .env file) in production.
"""
from __future__ import annotations

import os
from functools import lru_cache


def _env(key: str, default: str = "") -> str:
    return os.environ.get(key, default)


def _env_bool(key: str, default: bool) -> bool:
    raw = os.environ.get(key)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(key: str, default: int) -> int:
    try:
        return int(os.environ.get(key, str(default)))
    except ValueError:
        return default


def _env_list(key: str, default: str = "") -> list[str]:
    raw = os.environ.get(key, default)
    return [item.strip().lower() for item in raw.split(",") if item.strip()]


class Settings:
    """Process-wide settings. Instantiated once via get_settings()."""

    def __init__(self) -> None:
        # The zone this instance is authoritative for. Every dynamic host
        # lives at <label>.<base_domain>.
        self.base_domain: str = _env("LOONDNS_BASE_DOMAIN", "loondns.com").rstrip(".").lower()

        # Authoritative nameserver hostnames advertised in SOA/NS records.
        self.ns1: str = _env("LOONDNS_NS1", f"ns1.{self.base_domain}").rstrip(".").lower()
        self.ns2: str = _env("LOONDNS_NS2", f"ns2.{self.base_domain}").rstrip(".").lower()
        # Public IPs of the two nameservers. When ns1/ns2 live inside the zone
        # (ns1.loondns.com), we must serve their glue A/AAAA authoritatively.
        self.ns1_ip: str = _env("LOONDNS_NS1_IP", "")
        self.ns2_ip: str = _env("LOONDNS_NS2_IP", "")
        # Apex A/AAAA — where loondns.com itself (the dashboard/site) points.
        # Usually your web/Caddy box. Also served for www.<zone>.
        self.apex_ip: str = _env("LOONDNS_APEX_IP", "")
        self.apex_ipv6: str = _env("LOONDNS_APEX_IPV6", "")
        # SOA RNAME (zone admin email, with @ replaced by . per RFC 1035).
        self.soa_email: str = _env("LOONDNS_SOA_EMAIL", f"hostmaster@{self.base_domain}")
        # Published abuse contact (footer, /abuse page).
        self.abuse_email: str = _env("LOONDNS_ABUSE_EMAIL", f"abuse@{self.base_domain}")
        # A label that always resolves (TXT "ok") for uptime monitoring.
        self.health_name: str = _env("LOONDNS_HEALTH_NAME", "health").lower()

        # SEO / verification. google_site_verification renders a <meta> tag for
        # Search Console; apex_txt serves TXT record(s) at the zone apex (for
        # DNS-based verification / SPF / etc). Multiple values separated by '|'.
        # Google Safe Browsing API key — when set, `manage scan` checks where
        # names point against Google's phishing/malware lists and FLAGS matches
        # for admin review (never auto-disables). Empty = scanning is a no-op.
        self.safebrowsing_api_key: str = _env("LOONDNS_SAFEBROWSING_API_KEY", "")

        self.google_site_verification: str = _env("LOONDNS_GOOGLE_SITE_VERIFICATION", "")
        self.apex_txt: list[str] = [t.strip() for t in _env("LOONDNS_APEX_TXT", "").split("|") if t.strip()]
        # Infra TXT at arbitrary in-zone labels, e.g. _psl (Public Suffix List
        # validation), _dmarc, SPF on a subdomain. Format: "label:value|label:value"
        # (split on the FIRST colon, so values may contain https:// etc).
        self.extra_txt: dict[str, list[str]] = {}
        for entry in _env("LOONDNS_EXTRA_TXT", "").split("|"):
            entry = entry.strip()
            if ":" in entry:
                label, value = entry.split(":", 1)
                self.extra_txt.setdefault(label.strip().lower(), []).append(value.strip())
        # Apex MX records for inbound mail (e.g. an email-forwarding provider).
        # Format: "priority host|priority host", e.g. "10 mx1.forwardemail.net".
        self.apex_mx: list[tuple[int, str]] = []
        for entry in _env("LOONDNS_APEX_MX", "").split("|"):
            parts = entry.split()
            if len(parts) == 2 and parts[0].isdigit():
                self.apex_mx.append((int(parts[0]), parts[1].rstrip(".").lower()))

        # DNS listener. Port 5353 by default so it runs unprivileged in dev;
        # set to 53 (with cap_net_bind_service or root) in production.
        self.dns_host: str = _env("LOONDNS_DNS_HOST", "0.0.0.0")
        self.dns_port: int = _env_int("LOONDNS_DNS_PORT", 5353)
        self.default_ttl: int = _env_int("LOONDNS_DEFAULT_TTL", 60)
        self.soa_ttl: int = _env_int("LOONDNS_SOA_TTL", 3600)

        # DNS hardening. A short answer cache absorbs floods and cuts DB load;
        # per-source-IP query limits blunt reflection/amplification abuse.
        self.dns_cache_ttl: float = float(_env_int("LOONDNS_DNS_CACHE_TTL", 4))
        self.dns_cache_max: int = _env_int("LOONDNS_DNS_CACHE_MAX", 20000)
        self.dns_queries_per_min_per_ip: int = _env_int("LOONDNS_DNS_QPS_PER_IP", 240)

        # Web / API listener.
        self.web_host: str = _env("LOONDNS_WEB_HOST", "127.0.0.1")
        self.web_port: int = _env_int("LOONDNS_WEB_PORT", 8000)
        # Public base URL, used to build OAuth redirect URIs and shown in UI.
        self.public_url: str = _env("LOONDNS_PUBLIC_URL", f"http://localhost:{self.web_port}").rstrip("/")

        # Persistence. SQLite for dev; set DATABASE_URL to a Postgres DSN in prod.
        self.database_url: str = _env(
            "LOONDNS_DATABASE_URL",
            f"sqlite:///{os.path.join(os.getcwd(), 'loondns.db')}",
        )

        # When true, the app does NOT create tables on boot — you manage schema
        # with `alembic upgrade head`. Recommended in production.
        self.managed_migrations: bool = _env_bool("LOONDNS_MANAGED_MIGRATIONS", False)

        # Session signing key. MUST be overridden in production.
        self.secret_key: str = _env("LOONDNS_SECRET_KEY", "dev-insecure-change-me")

        # GitHub OAuth. When unset, only dev-login (below) is available.
        self.github_client_id: str = _env("LOONDNS_GITHUB_CLIENT_ID", "")
        self.github_client_secret: str = _env("LOONDNS_GITHUB_CLIENT_SECRET", "")

        # Google OAuth — so people without a GitHub account can sign in too.
        self.google_client_id: str = _env("LOONDNS_GOOGLE_CLIENT_ID", "")
        self.google_client_secret: str = _env("LOONDNS_GOOGLE_CLIENT_SECRET", "")

        # Dev login lets you sign in as any username without OAuth. NEVER
        # enable in production — it is an open door.
        self.dev_login: bool = _env_bool("LOONDNS_DEV_LOGIN", True)

        # Usernames (lowercase) that get the admin panel.
        self.admin_users: list[str] = _env_list("LOONDNS_ADMIN_USERS", "admin")

        # Blog comments. Public, anonymous (display name only), posted
        # immediately but rate-limited per IP and honeypot-guarded; admins
        # moderate. Set LOONDNS_COMMENTS_ENABLED=0 to close commenting.
        self.comments_enabled: bool = _env_bool("LOONDNS_COMMENTS_ENABLED", True)
        self.comment_max_len: int = _env_int("LOONDNS_COMMENT_MAX_LEN", 2000)
        self.comments_per_hour_per_ip: int = _env_int("LOONDNS_COMMENTS_PER_HOUR", 6)

        # Abuse limits.
        self.max_hosts_per_user: int = _env_int("LOONDNS_MAX_HOSTS_PER_USER", 25)
        self.registrations_per_hour: int = _env_int("LOONDNS_REGISTRATIONS_PER_HOUR", 10)
        self.updates_per_minute: int = _env_int("LOONDNS_UPDATES_PER_MINUTE", 30)

    @property
    def github_enabled(self) -> bool:
        return bool(self.github_client_id and self.github_client_secret)

    @property
    def google_enabled(self) -> bool:
        return bool(self.google_client_id and self.google_client_secret)


@lru_cache
def get_settings() -> Settings:
    return Settings()
