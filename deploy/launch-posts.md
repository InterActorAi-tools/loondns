# LoonDNS launch posts

Copy-paste drafts. Post from an account with some history, and **stay in the
comments for the first few hours** — engagement is what makes these land. Don't
cross-post everything the same hour; space them out over a few days.

---

## Show HN (news.ycombinator.com/submit)

**Title:**
```
Show HN: LoonDNS – free, open-source dynamic DNS (a self-hostable DuckDNS)
```
**URL:** `https://loondns.com`

**First comment (post immediately after submitting):**
```
I built LoonDNS, a free dynamic DNS service — point yourname.loondns.com at your
ever-changing home IP — that's also fully open-source and self-hostable.

How it's different from DuckDNS/No-IP:

- It runs its own authoritative DNS server (built on dnslib) that answers
  straight from the app's database. No PowerDNS, no zone files, no reload — an
  update is live on the very next query.
- Speaks three update protocols so existing tooling just works: a
  DuckDNS-compatible /update, standard dyndns2 (routers, ddclient, OPNsense),
  and a REST API.
- Wildcards, IPv6, and first-class Let's Encrypt DNS-01 — so you can get
  wildcard certs behind a dynamic IP.
- GitHub + Google login, scoped per-name tokens, abuse tooling (Google Safe
  Browsing flagging + admin takedowns), Prometheus metrics.
- Runs on two nameservers across two providers with health monitoring.

It's one small FastAPI + dnslib codebase — you can self-host it for your own
domain with Docker or systemd, or just use the free instance.

Code: https://github.com/InterActorAi-tools/loondns

It's early (just went public), so I'd really value feedback on the DNS-server
design and anything that'd make it more useful. Happy to answer questions.
```

---

## r/selfhosted

**Title:**
```
I built LoonDNS – a free, open-source, self-hostable dynamic DNS (DuckDNS alternative)
```
**Body:**
```
Like a lot of you I run stuff at home behind a dynamic IP, and I wanted a
dynamic-DNS that was free AND something I could actually run and trust myself.
So I built LoonDNS.

- Own authoritative DNS server (dnslib) — answers from the DB directly, so
  updates are live on the next query. No PowerDNS/zone files.
- Works with what you already use: DuckDNS-compatible URL, standard **dyndns2**
  (routers, ddclient, OPNsense, OpenWrt), and a REST API.
- **Wildcards, IPv6, and Let's Encrypt DNS-01** — wildcard certs on a dynamic IP.
- GitHub + Google sign-in, scoped tokens, Prometheus metrics, abuse tooling.
- Open source (MIT) — run it for your own domain with Docker/systemd, or use the
  free hosted instance.

Free instance: https://loondns.com
Code + self-host guide: https://github.com/InterActorAi-tools/loondns

Would love feedback — especially from anyone who's fought with ddns + Let's
Encrypt wildcards before. Happy to answer anything.
```
*(Check r/selfhosted's current self-promo rules before posting; "I built this"
posts are allowed but they like transparency + engagement.)*

---

## r/homelab

**Title:**
```
Free dynamic DNS with its own nameserver, wildcard + Let's Encrypt DNS-01 — open source (LoonDNS)
```
**Body:**
```
Built a dynamic-DNS for homelab remote access and wildcard certs on a dynamic IP:
LoonDNS.

- Point home.loondns.com (and *.home.loondns.com) at your WAN IP
- Update from your router/firewall via dyndns2, from a one-line cron, or REST
- Let's Encrypt DNS-01 for wildcard certs behind NAT
- IPv6, scoped tokens, runs on two nameservers w/ monitoring
- Open source (MIT), self-host it or use the free instance

https://loondns.com  ·  code: https://github.com/InterActorAi-tools/loondns

Feedback welcome.
```

---

## Also worth doing (low effort, compounding)
- **AlternativeTo** — add LoonDNS as a DuckDNS / No-IP / Dynu alternative.
- **r/HomeServer, r/HomeNetworking, r/Ubiquiti/pfSense/OPNsense** — answer "how do
  I get a domain for my home server" threads with it (genuinely, not spam).
- **awesome-selfhosted** — submit `deploy/awesome-selfhosted-loondns.yml` once the
  v0.1.0 release is 4 months old (~2027-04-24).
