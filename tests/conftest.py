"""Test configuration: point every component at one throwaway SQLite file.

Env must be set before any loondns module imports (config is cached), so this
runs at collection time.
"""
import os
import tempfile

_tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
_tmp.close()

os.environ["LOONDNS_DATABASE_URL"] = f"sqlite:///{_tmp.name}"
os.environ["LOONDNS_BASE_DOMAIN"] = "loondns.test"
os.environ["LOONDNS_DEV_LOGIN"] = "1"
os.environ["LOONDNS_SECRET_KEY"] = "test-secret"
os.environ["LOONDNS_ADMIN_USERS"] = "admin"
# Generous limits so rate-limiting doesn't trip the functional tests.
os.environ["LOONDNS_UPDATES_PER_MINUTE"] = "1000"
os.environ["LOONDNS_REGISTRATIONS_PER_HOUR"] = "1000"
os.environ["LOONDNS_DNS_QPS_PER_IP"] = "100000"
# Disable the answer cache so functional tests see DB state immediately (some
# tests mutate `disabled` directly, without going through the cache-busting
# service layer). The cache itself is covered by tests/test_cache.py.
os.environ["LOONDNS_DNS_CACHE_TTL"] = "0"
# Infra IPs so glue/apex/health resolution can be asserted.
os.environ["LOONDNS_APEX_TXT"] = "google-site-verification=testtoken123"
os.environ["LOONDNS_EXTRA_TXT"] = "_psl:https://github.com/publicsuffix/list/pull/9999"
os.environ["LOONDNS_APEX_MX"] = "10 mx1.forwardemail.net|20 mx2.forwardemail.net"
os.environ["LOONDNS_APEX_IP"] = "203.0.113.1"
os.environ["LOONDNS_NS1_IP"] = "203.0.113.2"
os.environ["LOONDNS_NS2_IP"] = "203.0.113.3"
