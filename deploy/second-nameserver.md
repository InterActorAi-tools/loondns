# Second nameserver (ns2)

Real redundancy: run `ns2.loondns.com` on a **separate box, different IP/network**
(a second Oracle Always-Free instance, or Hetzner/Fly/etc). Both nameservers
answer the same zone by sharing the primary's Postgres over a private WireGuard
tunnel, so there is a single source of truth and zero replication logic.

```
  world ─▶ ns1 (box A, 158.101.208.191) ─┐
                                          ├─▶ Postgres on box A
  world ─▶ ns2 (box B, NEW_IP) ──wg──────┘   (reached from box B over WireGuard)
```

## Steps

1. **Create box B** (Ubuntu 24.04), give it a reserved static IP, open ports
   **53/udp, 53/tcp** in its cloud firewall *and* OS iptables (see `bootstrap.sh`).

2. **WireGuard between A and B** (so Postgres never touches the public internet):
   ```bash
   sudo apt install -y wireguard
   # generate keys on each box: wg genkey | tee priv | wg pubkey > pub
   # box A = 10.8.0.1/24, box B = 10.8.0.2/24; peer each other's pubkey+endpoint.
   ```
   Result: box B can reach box A at `10.8.0.1`.

3. **Expose Postgres to the tunnel only.** On box A, publish Postgres on the
   WireGuard IP (edit the primary `docker-compose.yml` db service):
   ```yaml
   db:
     ports:
       - "10.8.0.1:5432:5432"   # WireGuard interface only — never 0.0.0.0
   ```
   `docker compose up -d db`.

4. **Deploy ns2 on box B.** Copy the repo over, create `.env.ns2` with the zone
   config copied from the primary `.env` (BASE_DOMAIN, NS1/NS2, NS*_IP, APEX_IP,
   APEX_TXT, APEX_MX, EXTRA_TXT, SECRET_KEY) plus:
   ```
   LOONDNS_DATABASE_URL=postgresql+psycopg://loondns:PASS@10.8.0.1:5432/loondns
   LOONDNS_MANAGED_MIGRATIONS=1   # box A owns the schema; ns2 only reads
   ```
   Then:
   ```bash
   docker compose -f deploy/docker-compose.ns2.yml up -d --build
   ```

5. **Register ns2's real IP** as glue at Namecheap (ns2.loondns.com → NEW_IP) and
   set `LOONDNS_NS2_IP=NEW_IP` on **both** boxes, redeploy.

6. **Verify:** `dig @NEW_IP loondns.com SOA +short` and
   `dig @NEW_IP health.loondns.com TXT +short` → `"ok"`.

Notes: the in-process answer cache uses a short TTL, so a write on box A is
visible on ns2 within a few seconds even though ns2 can't see box A's cache
generation. For most ddns use that is fine.
