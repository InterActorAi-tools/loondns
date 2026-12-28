#!/usr/bin/env python3
"""LoonDNS health monitor.

Runs on each nameserver via a systemd timer. Checks that the domain still
resolves globally (catches registry/clientHold problems), that both
nameservers answer, that the TLS cert isn't about to expire, and that the web
app is up. Alerts (ntfy / Telegram / webhook) ONLY when a check changes state,
so you get one message when something breaks and one when it recovers — never
spam. Pure stdlib + `dig`; config via environment (see /etc/loondns-monitor.env).
"""
from __future__ import annotations

import json
import os
import socket
import ssl
import subprocess
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone

DOMAIN = os.environ.get("LOONDNS_MON_DOMAIN", "loondns.com")
NS1 = os.environ.get("LOONDNS_MON_NS1", "158.101.208.191")
NS2 = os.environ.get("LOONDNS_MON_NS2", "192.3.105.44")
HEALTH = os.environ.get("LOONDNS_MON_HEALTH", f"health.{DOMAIN}")
CERT_WARN_DAYS = int(os.environ.get("LOONDNS_MON_CERT_DAYS", "14"))
# A nameserver check retries before it's declared down, so a single dropped
# UDP packet on a long inter-datacenter path doesn't page. A genuinely-down NS
# still fails every try (a few seconds total — well within one monitor cycle).
NS_TRIES = int(os.environ.get("LOONDNS_MON_NS_TRIES", "3"))
NS_RETRY_GAP = float(os.environ.get("LOONDNS_MON_NS_RETRY_GAP", "2"))
STATE = os.environ.get("LOONDNS_MON_STATE", "/var/lib/loondns-monitor/state.json")
HOST = socket.gethostname()


def dig(args: list[str]) -> str:
    try:
        r = subprocess.run(["dig", "+short", "+time=4", "+tries=1", *args],
                           capture_output=True, text=True, timeout=12)
        return r.stdout.strip()
    except Exception as e:
        return f"__err__ {e}"


def check_domain_global():
    r = dig(["@1.1.1.1", DOMAIN, "SOA"])
    ok = bool(r) and not r.startswith("__err__")
    return ok, (r if ok else "not resolvable via 1.1.1.1 (delegation/registry issue?)")


def check_ns(ip: str):
    last = "no response"
    for attempt in range(NS_TRIES):
        r = dig([f"@{ip}", HEALTH, "TXT"])
        if '"ok"' in r:
            return True, r
        last = r or "no response"
        if attempt < NS_TRIES - 1:
            time.sleep(NS_RETRY_GAP)
    return False, f"{last} (failed {NS_TRIES} tries)"


def check_cert():
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((DOMAIN, 443), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=DOMAIN) as ss:
                cert = ss.getpeercert()
        exp = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days = (exp - datetime.now(timezone.utc)).days
        return (days >= CERT_WARN_DAYS), f"{days}d left (exp {exp.date()})"
    except Exception as e:
        return False, f"TLS error: {e}"


def check_web():
    try:
        req = urllib.request.Request(f"https://{DOMAIN}/healthz", headers={"User-Agent": "loondns-monitor"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return (r.status == 200), f"HTTP {r.status}"
    except Exception as e:
        return False, f"error: {e}"


def run_checks():
    return {
        "domain_resolves": check_domain_global(),
        "ns1": check_ns(NS1),
        "ns2": check_ns(NS2),
        "cert": check_cert(),
        "web": check_web(),
    }


def alert(text: str) -> list[str]:
    sent = []
    topic = os.environ.get("NTFY_TOPIC")
    if topic:
        server = os.environ.get("NTFY_SERVER", "https://ntfy.sh").rstrip("/")
        try:
            urllib.request.urlopen(urllib.request.Request(
                f"{server}/{topic}", data=text.encode(),
                headers={"Title": f"LoonDNS alert ({HOST})", "Priority": "high", "Tags": "rotating_light"}),
                timeout=10)
            sent.append("ntfy")
        except Exception as e:
            print("ntfy failed:", e)
    tok, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if tok and chat:
        try:
            data = urllib.parse.urlencode({"chat_id": chat, "text": f"🚨 LoonDNS ({HOST})\n{text}"}).encode()
            urllib.request.urlopen(f"https://api.telegram.org/bot{tok}/sendMessage", data=data, timeout=10)
            sent.append("telegram")
        except Exception as e:
            print("telegram failed:", e)
    hook = os.environ.get("WEBHOOK_URL")
    if hook:
        try:
            urllib.request.urlopen(urllib.request.Request(
                hook, data=json.dumps({"text": text, "host": HOST}).encode(),
                headers={"Content-Type": "application/json"}), timeout=10)
            sent.append("webhook")
        except Exception as e:
            print("webhook failed:", e)
    return sent


def main():
    results = run_checks()
    now = {k: v[0] for k, v in results.items()}
    try:
        with open(STATE) as f:
            prev = json.load(f)
    except Exception:
        prev = {}

    changed = [k for k in now if prev.get(k) != now[k]]
    failing = [f"\u274c {k}: {results[k][1]}" for k in now if not now[k]]
    recovered = [k for k in changed if now[k] and k in prev]
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    overall = "OK" if all(now.values()) else "PROBLEM"
    print(f"{ts} {overall} " + " ".join(f"{k}={'ok' if now[k] else 'FAIL'}" for k in now))

    if changed and (failing or recovered):
        lines = [f"Status: {overall}  ({ts})"]
        if failing:
            lines += [""] + failing
        if recovered:
            lines += ["", "\u2705 recovered: " + ", ".join(recovered)]
        print("alert sent via:", alert("\n".join(lines)) or "none configured")

    os.makedirs(os.path.dirname(STATE), exist_ok=True)
    with open(STATE, "w") as f:
        json.dump(now, f)


if __name__ == "__main__":
    main()
