"""ns2 zone sync — copies users/hosts/records from ns1's Postgres into ns2's
local SQLite over the WireGuard tunnel, so the secondary nameserver serves
current data and keeps answering even if ns1 is down.

Deployed at /opt/loondns/sync_zone.py on ns2 and run every 60s by the
loondns-sync.timer systemd timer. Reads ns1 PG at the WireGuard IP (10.8.0.1).
"""
from sqlalchemy import create_engine

from loondns.db import Base
from loondns.models import User, Host, Record  # noqa: F401 (register tables)

SRC = "postgresql+psycopg://loondns:loondns@10.8.0.1:5432/loondns"
DST = "sqlite:////opt/loondns/zone.db"

src = create_engine(SRC, pool_pre_ping=True)
dst = create_engine(DST)
Base.metadata.create_all(dst)
with dst.connect() as c:
    c.exec_driver_sql("PRAGMA journal_mode=WAL")  # readers don't block during the swap

copy = [User.__table__, Host.__table__, Record.__table__]   # parents first
wipe = [Record.__table__, Host.__table__, User.__table__]   # children first
with src.connect() as sc, dst.begin() as dc:
    for t in wipe:
        dc.execute(t.delete())
    n = 0
    for t in copy:
        rows = [dict(r._mapping) for r in sc.execute(t.select())]
        if rows:
            dc.execute(t.insert(), rows)
            n += len(rows)
print(f"synced {n} rows")
