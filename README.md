# LoonDNS

[![tests](https://github.com/InterActorAi-tools/loondns/actions/workflows/ci.yml/badge.svg)](https://github.com/InterActorAi-tools/loondns/actions/workflows/ci.yml)

Self-hosted dynamic DNS. It runs its own authoritative DNS server that answers
straight from the application database (no PowerDNS, no zone files, no reload),
behind a web dashboard and three update protocols. This is the code that runs
[loondns.com](https://loondns.com).

## Demo

Claim a name, set your IP, and it resolves — in under a minute:

![LoonDNS demo: claim a name, set its IP, and dig resolves it](docs/images/demo.gif)

## Screenshots

| Landing | Sign in |
|---|---|
| [![LoonDNS landing page](docs/images/landing.jpg)](docs/images/landing.jpg) | [![Sign in with GitHub or Google](docs/images/login.jpg)](docs/images/login.jpg) |

Dashboard — claim names, set IPs, and see each name's live health at a glance:

[![LoonDNS dashboard with per-name health](docs/images/dashboard.jpg)](docs/images/dashboard.jpg)

## LoonDNS vs DuckDNS

| | DuckDNS | **LoonDNS** |
|---|---|---|
| Names per account | 5 | **25** (configurable) |
| Record types | A, AAAA, TXT | A, AAAA, TXT, MX + **wildcard** |
| Update protocols | its own `/update` | **DuckDNS-compatible + dyndns2 + REST** |
| Router / ddclient | via workarounds | **native dyndns2** |
| Let's Encrypt DNS-01 | one TXT | **first-class `_acme-challenge`** |
| Accounts | token only | **GitHub + Google OAuth + scoped tokens** |
| IPv6 & wildcard | partial | **yes** |
| Abuse tooling | — | **admin takedowns, bans, audit log** |
| DNS backend | Route 53 (theirs) | **self-contained, runs anywhere** |
| Self-hostable | no | **yes — this repo** |

## What it does

- Authoritative DNS server built on `dnslib`, serving A / AAAA / TXT / MX / NS /
  SOA and wildcards straight from the DB.
- Three update protocols so existing tooling just works:
  - DuckDNS-compatible `GET /update`
  - dyndns2 `GET /nic/update` (routers, ddclient, OPNsense…)
  - JSON REST `/api/v1/*`
- Per-account scoped tokens, GitHub OAuth login, admin abuse console + audit log.
- Let's Encrypt DNS-01 (`_acme-challenge` TXT), IPv6, configurable apex A/MX/TXT.
- Answer cache + per-IP query limits + `ANY` minimization to blunt DNS abuse.
- Prometheus `/metrics`, a `/status` page, `/ip` echo, and a live `/check` tool.

## Requirements

- Python 3.12+
- For production: a domain you can delegate, a VPS that can bind port 53, Docker.

## Quick start (local)

```
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt

# DNS on 5354 so it runs unprivileged; web on 8000; dev-login on.
LOONDNS_DNS_PORT=5354 python -m loondns all
```

Open http://localhost:8000 and sign in with the dev login (any username). Then:

```
# claim "home" in the dashboard, point it at an IP, and resolve it:
dig @127.0.0.1 -p 5354 home.loondns.com +short
dig @127.0.0.1 -p 5354 anything.home.loondns.com +short   # wildcard
```

Run modes:

```
python -m loondns all    # DNS + web in one process (simplest)
python -m loondns web    # web / API only
python -m loondns dns    # authoritative DNS only
```

## Update a record

```
# DuckDNS-compatible (omit ip= to auto-detect your source IP)
curl "http://localhost:8000/update?domains=home&token=TOKEN&ip=203.0.113.7"

# dyndns2 — username is ignored, password is the token
curl -u "any:TOKEN" "http://localhost:8000/nic/update?hostname=home&myip=203.0.113.7"

# REST
curl -X PUT "http://localhost:8000/api/v1/hosts/home/ip" \
     -H "Authorization: Bearer TOKEN" -d '{"ip":"203.0.113.7"}'
```

Full parameter reference: [`/spec`](https://loondns.com/spec). Client configs for
routers/NAS/etc: [`/install`](https://loondns.com/install).

## Configuration

Everything is an environment variable with a local-dev default — see
[`.env.example`](.env.example). The ones you'll actually set:

```
LOONDNS_BASE_DOMAIN       zone you're authoritative for (e.g. loondns.com)
LOONDNS_NS1 / _NS2        nameserver hostnames advertised in NS/SOA
LOONDNS_NS1_IP / _NS2_IP  glue A records for those nameservers
LOONDNS_APEX_IP           where the zone apex (the site) points
LOONDNS_APEX_MX           apex MX, "prio host|prio host"
LOONDNS_APEX_TXT          apex TXT record(s), pipe-separated (SPF, verification…)
LOONDNS_EXTRA_TXT         TXT at arbitrary labels, "label:value|…" (_dmarc, _psl…)
LOONDNS_SECRET_KEY        session signing key (required in prod)
LOONDNS_DEV_LOGIN         1 locally, MUST be 0 in production
LOONDNS_GITHUB_CLIENT_ID / _SECRET   OAuth login
LOONDNS_DATABASE_URL      sqlite:///… (dev) or postgresql+psycopg://… (prod)
LOONDNS_MANAGED_MIGRATIONS  1 to manage schema with Alembic instead of create_all
```

## Management CLI

Bootstrap and operate without the web login (handy before OAuth is set up):

```
python -m loondns.manage createuser alice --admin
python -m loondns.manage host alice home --ip 203.0.113.7
python -m loondns.manage token alice --host home      # prints the token once
python -m loondns.manage list hosts
python -m loondns.manage disable home
```

In Docker: `docker compose exec -T loondns python -m loondns.manage list hosts`.

## Tests

```
pip install pytest
pytest -q
```

## Deploy

Docker (LoonDNS + Caddy for automatic HTTPS + Postgres):

```
cp .env.example .env        # edit BASE_DOMAIN, SECRET_KEY, IPs, OAuth…
docker compose up -d --build
```

DNS (port 53) is published straight to the host; the web app sits behind Caddy.
Point your registrar's `NS` records at this host and it serves the whole zone.

There are also systemd units and helper scripts in [`deploy/`](deploy/):
`bootstrap.sh` (host prep), `backup.sh` (Postgres dumps), `second-nameserver.md`
(redundant ns2), and `PSL-SUBMISSION.md` (Public Suffix List).

Ubuntu note: `systemd-resolved` holds port 53. Free it with
`DNSStubListener=no` in `/etc/systemd/resolved.conf` (and point
`/etc/resolv.conf` at `/run/systemd/resolve/resolv.conf`).

## How it works

One database is the single source of truth. The web/API layer writes to it; the
DNS server reads from it and answers queries directly — a write is visible on the
next lookup (a short in-process cache, invalidated on write, absorbs floods). No
zone files, no `rndc reload`. Postgres in production, SQLite for local dev.

## Project layout

```
loondns/
  config.py       env-driven settings
  db.py models.py SQLAlchemy engine + schema
  dnsserver.py    authoritative resolver (dnslib)
  dnscache.py     short-TTL answer cache
  abuse.py        validation, reserved names, rate limiting
  services.py     shared host/record/token logic
  api.py          /update, /nic/update, /api/v1/*
  auth.py web.py  OAuth + dashboard
  admin.py ops.py abuse console + metrics/robots/sitemap/status
  manage.py       admin CLI
  app.py main.py  FastAPI app + process entrypoints
templates/ static/ deploy/ migrations/ tests/
```

## License

MIT — see [LICENSE](LICENSE).
