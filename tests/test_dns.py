"""Authoritative-resolver behaviour."""
from dnslib import RCODE, DNSRecord

from loondns.db import init_db, session_scope
from loondns.dnsserver import LoonDNSResolver
from loondns.models import Host, Record, User


def _seed():
    init_db()
    with session_scope() as s:
        if s.query(User).filter(User.username == "dnsuser").first():
            return
        u = User(username="dnsuser", provider="dev")
        s.add(u)
        s.flush()
        h = Host(name="box", owner_id=u.id)
        s.add(h)
        s.flush()
        s.add(Record(host_id=h.id, sub="@", rtype="A", content="203.0.113.10", ttl=60))
        s.add(Record(host_id=h.id, sub="@", rtype="AAAA", content="2001:db8::10", ttl=60))
        s.add(Record(host_id=h.id, sub="_acme-challenge", rtype="TXT", content="acme-xyz", ttl=60))


def _ask(name, qtype):
    r = LoonDNSResolver()
    reply = r.resolve(DNSRecord.question(name, qtype), None)
    return RCODE[reply.header.rcode], [str(rr.rdata) for rr in reply.rr]


def test_apex_records():
    _seed()
    rc, ans = _ask("box.loondns.test", "A")
    assert rc == "NOERROR" and ans == ["203.0.113.10"]
    rc, ans = _ask("box.loondns.test", "AAAA")
    assert rc == "NOERROR" and ans == ["2001:db8::10"]


def test_wildcard_inherits_apex():
    _seed()
    rc, ans = _ask("anything.box.loondns.test", "A")
    assert rc == "NOERROR" and ans == ["203.0.113.10"]


def test_acme_txt():
    _seed()
    rc, ans = _ask("_acme-challenge.box.loondns.test", "TXT")
    assert rc == "NOERROR" and ans == ['"acme-xyz"']


def test_nxdomain_for_unknown():
    _seed()
    rc, _ = _ask("ghost.loondns.test", "A")
    assert rc == "NXDOMAIN"


def test_noerror_no_data_for_wrong_type():
    _seed()
    rc, ans = _ask("box.loondns.test", "MX")
    assert rc == "NOERROR" and ans == []


def test_refused_out_of_zone():
    _seed()
    rc, _ = _ask("example.com", "A")
    assert rc == "REFUSED"


def test_soa_and_ns_at_apex():
    _seed()
    rc, ans = _ask("loondns.test", "SOA")
    assert rc == "NOERROR" and len(ans) == 1
    rc, ans = _ask("loondns.test", "NS")
    assert rc == "NOERROR" and len(ans) == 2


def test_any_is_minimized():
    _seed()
    rc, ans = _ask("box.loondns.test", "ANY")
    assert rc == "NOERROR" and ans == ['"RFC8482"']  # RFC 8482-style, not expanded


def test_apex_a_served():
    _seed()
    rc, ans = _ask("loondns.test", "A")
    assert rc == "NOERROR" and ans == ["203.0.113.1"]


def test_nameserver_glue():
    _seed()
    rc, ans = _ask("ns1.loondns.test", "A")
    assert rc == "NOERROR" and ans == ["203.0.113.2"]
    rc, ans = _ask("ns2.loondns.test", "A")
    assert rc == "NOERROR" and ans == ["203.0.113.3"]


def test_apex_txt_verification():
    _seed()
    rc, ans = _ask("loondns.test", "TXT")
    assert rc == "NOERROR" and ans == ['"google-site-verification=testtoken123"']


def test_apex_mx():
    _seed()
    rc, ans = _ask("loondns.test", "MX")
    assert rc == "NOERROR"
    assert "10 mx1.forwardemail.net." in ans and "20 mx2.forwardemail.net." in ans


def test_psl_infra_txt():
    _seed()
    rc, ans = _ask("_psl.loondns.test", "TXT")
    assert rc == "NOERROR" and ans == ['"https://github.com/publicsuffix/list/pull/9999"']


def test_www_and_health():
    _seed()
    rc, ans = _ask("www.loondns.test", "A")
    assert rc == "NOERROR" and ans == ["203.0.113.1"]
    rc, ans = _ask("health.loondns.test", "TXT")
    assert rc == "NOERROR" and ans == ['"ok"']


def test_disabled_host_is_nxdomain():
    _seed()
    with session_scope() as s:
        h = s.query(Host).filter(Host.name == "box").one()
        h.disabled = True
    rc, _ = _ask("box.loondns.test", "A")
    assert rc == "NXDOMAIN"
    with session_scope() as s:  # restore for other tests
        h = s.query(Host).filter(Host.name == "box").one()
        h.disabled = False
