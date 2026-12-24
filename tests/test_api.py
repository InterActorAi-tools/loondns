"""End-to-end: web flow + all three update protocols + abuse rules + admin."""
from dnslib import RCODE, DNSRecord
from fastapi.testclient import TestClient

from loondns.app import app
from loondns.dnsserver import LoonDNSResolver


def dns(name, qtype):
    reply = LoonDNSResolver().resolve(DNSRecord.question(name, qtype), None)
    return RCODE[reply.header.rcode], [str(rr.rdata) for rr in reply.rr]


def login(client, username):
    r = client.post("/auth/dev", data={"username": username}, follow_redirects=False)
    assert r.status_code == 302


def make_client(username="tester"):
    client = TestClient(app)
    login(client, username)
    return client


def account_token(client):
    client.post("/tokens", data={"name": "api"}, follow_redirects=False)
    page = client.get("/").text
    # the freshly-issued secret is rendered once in a .secret block
    import re

    m = re.search(r'<div class="secret">([^<]+)</div>', page)
    assert m, "secret not shown"
    return m.group(1).strip()


def test_web_create_and_resolve():
    client = make_client("alice")
    r = client.post("/hosts", data={"name": "alicebox", "ip": "203.0.113.20"}, follow_redirects=False)
    assert r.status_code == 302
    rc, ans = dns("alicebox.loondns.test", "A")
    assert rc == "NOERROR" and ans == ["203.0.113.20"]


def test_duckdns_update():
    client = make_client("bob")
    client.post("/hosts", data={"name": "bobbox"}, follow_redirects=False)
    tok = account_token(client)
    r = client.get(f"/update?domains=bobbox&token={tok}&ip=198.51.100.5")
    assert r.text.strip() == "OK"
    assert dns("bobbox.loondns.test", "A")[1] == ["198.51.100.5"]
    # bad token -> KO
    assert client.get("/update?domains=bobbox&token=nope&ip=1.2.3.4").text.strip() == "KO"


def test_duckdns_txt_for_acme():
    client = make_client("carol")
    client.post("/hosts", data={"name": "carolbox"}, follow_redirects=False)
    tok = account_token(client)
    r = client.get(f"/update?domains=carolbox&token={tok}&txt=hello-acme")
    assert r.text.strip() == "OK"
    assert dns("_acme-challenge.carolbox.loondns.test", "TXT")[1] == ['"hello-acme"']


def test_dyndns2_basic_auth_and_token():
    client = make_client("dave")
    client.post("/hosts", data={"name": "davebox"}, follow_redirects=False)
    tok = account_token(client)
    # via basic auth (user ignored, password = token)
    r = client.get("/nic/update?hostname=davebox&myip=203.0.113.30", auth=("any", tok))
    assert r.text.strip() == "good 203.0.113.30"
    # second identical update -> nochg
    r = client.get("/nic/update?hostname=davebox&myip=203.0.113.30", auth=("any", tok))
    assert r.text.strip() == "nochg 203.0.113.30"
    # bad auth
    r = client.get("/nic/update?hostname=davebox&myip=1.2.3.4", auth=("any", "wrong"))
    assert r.text.strip() == "badauth"


def test_rest_api():
    client = make_client("erin")
    client.post("/hosts", data={"name": "erinbox"}, follow_redirects=False)
    tok = account_token(client)
    h = {"Authorization": f"Bearer {tok}"}
    assert client.get("/api/v1/whoami", headers=h).json()["username"] == "erin"
    r = client.put("/api/v1/hosts/erinbox/ip", json={"ip": "198.51.100.9"}, headers=h)
    assert r.json()["changed"] is True
    assert dns("erinbox.loondns.test", "A")[1] == ["198.51.100.9"]
    hosts = client.get("/api/v1/hosts", headers=h).json()["hosts"]
    assert any(x["name"] == "erinbox" for x in hosts)


def test_reserved_and_phishy_names_rejected():
    client = make_client("frank")
    client.post("/hosts", data={"name": "admin"}, follow_redirects=False)
    assert "reserved" in client.get("/").text.lower()
    client.post("/hosts", data={"name": "paypal-login"}, follow_redirects=False)
    assert "impersonate" in client.get("/").text.lower()


def test_invalid_ip_rejected():
    client = make_client("grace")
    client.post("/hosts", data={"name": "gracebox"}, follow_redirects=False)
    client.post("/hosts/gracebox/ip", data={"ip": "999.1.1.1"}, follow_redirects=False)
    assert "not a valid ip" in client.get("/").text.lower()


def test_admin_disable_takedown():
    admin = make_client("admin")
    victim = make_client("mallory")
    victim.post("/hosts", data={"name": "spambox", "ip": "203.0.113.99"}, follow_redirects=False)
    assert dns("spambox.loondns.test", "A")[0] == "NOERROR"
    r = admin.post("/admin/hosts/spambox/disable", data={"reason": "phishing"}, follow_redirects=False)
    assert r.status_code == 302
    assert dns("spambox.loondns.test", "A")[0] == "NXDOMAIN"


def test_ops_endpoints():
    client = make_client("opsy")
    client.post("/hosts", data={"name": "opsbox", "ip": "203.0.113.5"}, follow_redirects=False)
    m = client.get("/metrics")
    assert m.status_code == 200 and "loondns_hosts_total" in m.text
    assert client.get("/terms").status_code == 200
    assert client.get("/abuse").status_code == 200
    assert client.get("/healthz").json()["zone"] == "loondns.test"
    # public docs pages render
    for path in ("/spec", "/faq", "/install"):
        r = client.get(path)
        assert r.status_code == 200 and "loondns" in r.text.lower()
    # RFC 9116 security.txt
    sec = client.get("/.well-known/security.txt")
    assert sec.status_code == 200
    assert "Contact: mailto:security@loondns.test" in sec.text and "Expires:" in sec.text


def test_seo_robots_sitemap_and_meta():
    client = TestClient(app)
    robots = client.get("/robots.txt")
    assert robots.status_code == 200 and "Sitemap:" in robots.text
    sm = client.get("/sitemap.xml")
    assert sm.status_code == 200 and "<urlset" in sm.text and "/spec" in sm.text
    # landing has description meta + canonical + og tags
    home = client.get("/").text
    assert 'name="description"' in home and 'rel="canonical"' in home
    assert 'property="og:image"' in home and "application/ld+json" in home


def test_blog_index_and_posts():
    c = TestClient(app)
    idx = c.get("/guides")
    assert idx.status_code == 200 and "dynamic DNS" in idx.text
    p = c.get("/guides/duckdns-alternative")
    assert p.status_code == 200 and "DuckDNS" in p.text
    assert "application/ld+json" in p.text          # JSON-LD article schema
    assert c.get("/guides/what-is-dynamic-dns").status_code == 200
    assert c.get("/guides/nope-not-real", follow_redirects=False).status_code == 302
    # sitemap + RSS
    assert "/guides/duckdns-alternative" in c.get("/sitemap.xml").text
    feed = c.get("/guides/feed.xml")
    assert feed.status_code == 200 and "<rss" in feed.text
    # /blog redirects to /guides
    assert c.get("/blog", follow_redirects=False).status_code == 301


def test_blog_comments_and_moderation():
    import re
    c = TestClient(app)
    slug = "what-is-dynamic-dns"
    r = c.post(f"/guides/{slug}/comments",
               data={"author": "Dana", "body": "Clear explainer, thanks!"}, follow_redirects=False)
    assert r.status_code == 302
    page = c.get(f"/guides/{slug}").text
    assert "Clear explainer" in page and "Dana" in page
    # honeypot: a filled 'website' field is silently dropped
    c.post(f"/guides/{slug}/comments",
           data={"author": "Bot", "body": "spammy text here", "website": "http://x"}, follow_redirects=False)
    assert "spammy text here" not in c.get(f"/guides/{slug}").text
    # empty body rejected
    c.post(f"/guides/{slug}/comments", data={"author": "X", "body": "   "}, follow_redirects=False)
    # admin can delete
    admin = make_client("admin")
    adm = admin.get("/admin").text
    m = re.search(r"/admin/comments/(\d+)/delete", adm)
    assert m, "comment not listed in admin"
    admin.post(f"/admin/comments/{m.group(1)}/delete", follow_redirects=False)
    assert "Clear explainer" not in c.get(f"/guides/{slug}").text


def test_dashboard_name_health_badges():
    c = make_client("healthuser")
    c.post("/hosts", data={"name": "livebox", "ip": "203.0.113.9"}, follow_redirects=False)
    c.post("/hosts", data={"name": "emptybox"}, follow_redirects=False)
    page = c.get("/").text
    assert "live" in page and "no IP set" in page


def test_ip_echo():
    client = TestClient(app)
    r = client.get("/ip")
    assert r.status_code == 200 and r.text.strip()
    assert "ip" in client.get("/ip", params={"format": "json"}).json()


def test_check_and_status():
    c = make_client("checker")
    c.post("/hosts", data={"name": "checkbox", "ip": "203.0.113.88"}, follow_redirects=False)
    page = c.get("/check", params={"name": "checkbox"}).text
    assert "203.0.113.88" in page
    missing = c.get("/check", params={"name": "nosuchname99"}).text
    assert "not found" in missing.lower()
    st = c.get("/status")
    assert st.status_code == 200 and "Operational" in st.text


def test_google_disabled_redirects_to_login():
    client = TestClient(app)
    r = client.get("/auth/google", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/login"


def test_unique_username_dedupes_and_sanitizes():
    from loondns.auth import _unique_username
    from loondns.db import session_scope
    from loondns.services import get_or_create_user

    with session_scope() as s:
        get_or_create_user(s, provider="google", provider_id="gsub1", username="dupe", email="")
    with session_scope() as s:
        assert _unique_username(s, "dupe") == "dupe-2"          # deduped
        assert _unique_username(s, "Weird@Name!") == "weirdname"  # sanitized


def test_safebrowsing_no_key_is_noop():
    from loondns.safebrowsing import check_urls

    assert check_urls(["http://x.loondns.test/"]) == {}


def test_abuse_flag_review_flow():
    from loondns.db import session_scope
    from loondns.models import AbuseFlag

    with session_scope() as s:
        s.add(AbuseFlag(host="scambox", threat="SOCIAL_ENGINEERING", detail="http://scambox.loondns.test/"))

    admin = make_client("admin")
    page = admin.get("/admin").text
    assert "scambox" in page and "SOCIAL_ENGINEERING" in page  # shown for review

    with session_scope() as s:
        fid = s.query(AbuseFlag).filter(AbuseFlag.host == "scambox").first().id
    r = admin.post(f"/admin/flags/{fid}/dismiss", follow_redirects=False)
    assert r.status_code == 302
    with session_scope() as s:
        assert s.query(AbuseFlag).filter(AbuseFlag.host == "scambox").first().resolved is True


def test_ownership_isolation():
    a = make_client("owner1")
    a.post("/hosts", data={"name": "ownedbox", "ip": "203.0.113.77"}, follow_redirects=False)
    b = make_client("owner2")
    tok_b = account_token(b)
    # owner2's token must not update owner1's host
    r = b.get(f"/update?domains=ownedbox&token={tok_b}&ip=1.1.1.1")
    assert r.text.strip() == "KO"
    assert dns("ownedbox.loondns.test", "A")[1] == ["203.0.113.77"]
