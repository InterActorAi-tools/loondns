"""The authoritative DNS server.

A from-scratch authoritative server (built on dnslib) that answers directly
from the application database — no PowerDNS, no zone files, no reload step.
Writes to the API are visible to DNS on the very next query.

Hardening for a hostile public internet:
  * short-TTL answer cache (dnscache) absorbs floods and cuts DB load;
  * per-source-IP query rate limiting blunts reflection/amplification;
  * ANY is never expanded (RFC 8482-style minimal answer);
  * negative answers (NXDOMAIN/NODATA) are cached to survive random-subdomain
    "water torture" floods.

Zone shape for base_domain = "loondns.com":

    loondns.com.                  SOA / NS / apex A(AAAA)  (apex_ip)
    ns1/ns2.loondns.com.          A                        (glue, ns*_ip)
    www.loondns.com.              A/AAAA                   (apex_ip)
    health.loondns.com.           TXT "ok"                 (uptime probe)
    alice.loondns.com.            A / AAAA                 (a Host's records)
    *.alice.loondns.com.          -> alice's A/AAAA         (wildcard fallback)
    _acme-challenge.alice...      TXT                      (ACME DNS-01)
"""
from __future__ import annotations

import logging
import time

from dnslib import AAAA, MX, NS, QTYPE, RCODE, RR, SOA, TXT, A
from dnslib.server import BaseResolver, DNSServer

from . import dnscache
from .abuse import rate_limiter
from .config import get_settings
from .db import session_scope
from .dnscache import Answer
from .models import Host, Record

log = logging.getLogger("loondns.dns")


class LoonDNSResolver(BaseResolver):
    def __init__(self) -> None:
        self.settings = get_settings()
        self.base = self.settings.base_domain
        self.zone_suffix = "." + self.base
        self.soa_rname = self.settings.soa_email.replace("@", ".")

    # -- rdata builders ----------------------------------------------------

    def _soa(self) -> SOA:
        serial = int(time.time())
        return SOA(
            mname=self.settings.ns1,
            rname=self.soa_rname,
            times=(serial, 3600, 600, 604800, self.settings.default_ttl),
        )

    def _mk_rdata(self, rtype: str, content: str):
        if rtype == "A":
            return A(content)
        if rtype == "AAAA":
            return AAAA(content)
        if rtype == "TXT":
            return TXT(content)
        if rtype == "NS":
            return NS(content)
        if rtype == "MX":
            pref, host = content.split(" ", 1)
            return MX(host, preference=int(pref))
        if rtype == "SOA":
            return self._soa()
        raise ValueError(f"unsupported rtype {rtype}")

    # -- name parsing ------------------------------------------------------

    def _split_qname(self, qname: str) -> tuple[str, str]:
        """('_acme-challenge.alice.loondns.com') -> ('alice', '_acme-challenge')."""
        prefix = qname[: -len(self.zone_suffix)]
        labels = prefix.split(".")
        host_label = labels[-1]
        sub = ".".join(labels[:-1]) if len(labels) > 1 else "@"
        return host_label, sub

    def _special_records(self, qname: str) -> list[tuple[str, str]] | None:
        """Infra names served from config (glue/apex/health). None if not special."""
        s = self.settings
        if qname == s.ns1:
            return [("A", s.ns1_ip)]
        if qname == s.ns2:
            return [("A", s.ns2_ip)]
        if qname == f"www.{self.base}":
            return [("A", s.apex_ip), ("AAAA", s.apex_ipv6)]
        if qname == f"{s.health_name}.{self.base}":
            return [("TXT", "ok")]
        # Infra TXT at arbitrary single labels (e.g. _psl for PSL validation).
        label = qname[: -len(self.zone_suffix)] if qname.endswith(self.zone_suffix) else ""
        if label in s.extra_txt:
            return [("TXT", v) for v in s.extra_txt[label]]
        return None

    # -- resolution (pure: returns an Answer, no packet) -------------------

    def compute(self, qname: str, qtype: str) -> Answer:
        s = self.settings

        # ANY: never expand (anti-amplification, RFC 8482 spirit).
        if qtype == "ANY":
            if qname == self.base or qname.endswith(self.zone_suffix):
                return Answer(RCODE.NOERROR, [(qname, "TXT", 60, "RFC8482")])
            return Answer(RCODE.REFUSED)

        # Apex: SOA / NS / optional apex address.
        if qname == self.base:
            if qtype == "SOA":
                return Answer(RCODE.NOERROR, [(self.base, "SOA", s.soa_ttl, "")])
            if qtype == "NS":
                return Answer(
                    RCODE.NOERROR,
                    [(self.base, "NS", s.soa_ttl, s.ns1), (self.base, "NS", s.soa_ttl, s.ns2)],
                )
            if qtype == "A" and s.apex_ip:
                return Answer(RCODE.NOERROR, [(self.base, "A", s.default_ttl, s.apex_ip)])
            if qtype == "AAAA" and s.apex_ipv6:
                return Answer(RCODE.NOERROR, [(self.base, "AAAA", s.default_ttl, s.apex_ipv6)])
            if qtype == "TXT" and s.apex_txt:
                return Answer(RCODE.NOERROR, [(self.base, "TXT", s.default_ttl, v) for v in s.apex_txt])
            if qtype == "MX" and s.apex_mx:
                return Answer(RCODE.NOERROR, [(self.base, "MX", s.default_ttl, f"{pref} {host}") for pref, host in s.apex_mx])
            return Answer(RCODE.NOERROR, [], soa_authority=True)  # NODATA

        if not qname.endswith(self.zone_suffix):
            return Answer(RCODE.REFUSED)  # outside our zone

        # Infra names (glue / www / health).
        special = self._special_records(qname)
        if special is not None:
            recs = [(qname, rt, s.default_ttl, val) for rt, val in special if val and rt == qtype]
            if recs:
                return Answer(RCODE.NOERROR, recs)
            return Answer(RCODE.NOERROR, [], soa_authority=True)  # name exists, NODATA

        # User hosts.
        host_label, sub = self._split_qname(qname)
        with session_scope() as session:
            host = session.query(Host).filter(Host.name == host_label).one_or_none()
            if host is None or host.disabled:
                return Answer(RCODE.NXDOMAIN, [], soa_authority=True)
            matched = self._match(session, host, sub, qtype)
            recs = [(qname, rt, ttl, content) for rt, content, ttl in matched]

        if recs:
            return Answer(RCODE.NOERROR, recs)
        return Answer(RCODE.NOERROR, [], soa_authority=True)  # NODATA

    def _match(self, session, host: Host, sub: str, qtype: str) -> list[tuple[str, str, int]]:
        wanted = (qtype,)
        out: list[tuple[str, str, int]] = []
        rows = session.query(Record).filter(Record.host_id == host.id, Record.sub == sub).all()
        for r in rows:
            if r.rtype in wanted:
                out.append((r.rtype, r.content, r.ttl))

        # Wildcard: a non-apex label with no A/AAAA of its own inherits the
        # apex address records. TXT never wildcards.
        if sub != "@" and qtype in ("A", "AAAA") and not out:
            apex_rows = (
                session.query(Record)
                .filter(Record.host_id == host.id, Record.sub == "@", Record.rtype == qtype)
                .all()
            )
            out.extend((r.rtype, r.content, r.ttl) for r in apex_rows)
        return out

    # -- packet handling ---------------------------------------------------

    def resolve(self, request, handler):  # noqa: ANN001 (dnslib signature)
        reply = request.reply()
        reply.header.aa = 1
        qname = str(request.q.qname).rstrip(".").lower()
        qtype = QTYPE[request.q.qtype]

        # Per-source-IP query rate limit (drops the cheapest amplification abuse).
        ip = ""
        if handler is not None and getattr(handler, "client_address", None):
            ip = handler.client_address[0]
        if ip and not rate_limiter.check(
            f"dnsq:{ip}", self.settings.dns_queries_per_min_per_ip, 60
        ):
            reply.header.rcode = RCODE.REFUSED
            return reply

        try:
            answer = dnscache.get(qname, qtype)
            if answer is None:
                answer = self.compute(qname, qtype)
                dnscache.put(qname, qtype, answer, self.settings.dns_cache_ttl, self.settings.dns_cache_max)
            reply.header.rcode = answer.rcode
            for name, rtype, ttl, content in answer.records:
                reply.add_answer(RR(name, getattr(QTYPE, rtype), ttl=ttl, rdata=self._mk_rdata(rtype, content)))
            if answer.soa_authority:
                reply.add_auth(RR(self.base, QTYPE.SOA, ttl=self.settings.soa_ttl, rdata=self._soa()))
        except Exception:
            log.exception("resolver error")
            reply.header.rcode = RCODE.SERVFAIL
        return reply


def build_servers() -> list[DNSServer]:
    settings = get_settings()
    resolver = LoonDNSResolver()
    udp = DNSServer(resolver, port=settings.dns_port, address=settings.dns_host, tcp=False)
    tcp = DNSServer(resolver, port=settings.dns_port, address=settings.dns_host, tcp=True)
    return [udp, tcp]


def serve_forever() -> None:
    settings = get_settings()
    servers = build_servers()
    for s in servers:
        s.start_thread()
    log.info("DNS listening on %s:%s (zone %s)", settings.dns_host, settings.dns_port, settings.base_domain)
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        for s in servers:
            s.stop()
