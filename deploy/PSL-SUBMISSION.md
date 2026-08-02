# Public Suffix List submission

Everything needed to add `loondns.com` to the [Public Suffix List](https://github.com/publicsuffix/list).

## 1. The entry

In `public_suffix_list.dat`, inside the `// ===BEGIN PRIVATE DOMAINS===` block,
add (in roughly alphabetical position — the CI linter will flag it if off):

```
// LoonDNS : https://loondns.com
// Submitted by YOUR NAME <your-email>
loondns.com
```

## 2. Pull-request title

```
Add loondns.com (LoonDNS dynamic DNS provider)
```

## 3. Pull-request description

```
Please add `loondns.com` to the PRIVATE DOMAINS section.

LoonDNS (https://loondns.com) is a free, public dynamic DNS provider. Users
register their own subdomains (e.g. alice.loondns.com) and point them at their
changing home/server IPs. Each subdomain is delegated to a distinct third party
and is an independent security and cookie boundary — which is exactly why PSL
inclusion is needed:

- browsers must treat each *.loondns.com as its own site, so cookies, storage
  and same-origin state cannot leak between unrelated users;
- Safe Browsing and anti-abuse systems should be able to flag a single
  subdomain without penalizing the whole registrable domain.

The service is live, runs its own authoritative nameservers (ns1/ns2.loondns.com),
publishes an abuse contact (abuse@loondns.com), and is open source:
https://github.com/InterActorAi-tools/loondns

Domain control is proven via the _psl.loondns.com TXT record pointing to this PR
(added right after opening it).

Contact: YOUR NAME <your-email>
```

## 4. Prove domain control

The PSL validator requires a TXT record at `_psl.loondns.com` containing the PR
URL. Once the PR is open and you have its URL, set it on the server:

```
# in ~/loondns/.env, add the PR url to LOONDNS_EXTRA_TXT (pipe-separated):
LOONDNS_EXTRA_TXT=_dmarc:v=DMARC1; ... |_psl:https://github.com/publicsuffix/list/pull/XXXX
# then:
sudo docker compose up -d --force-recreate loondns
```

Verify: `dig TXT _psl.loondns.com +short` → the PR URL. Then re-run the PR's
checks (push an empty commit or comment) so the validator re-reads DNS.

## 5. After merge

Merges take days–weeks (volunteer maintainers); propagation into shipped browser
releases then takes months. Track with `git log` on the PR and by watching for
`loondns.com` in browser PSL snapshots.
