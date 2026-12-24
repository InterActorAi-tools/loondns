"""ORM models.

Data model
----------
User        an authenticated account (via GitHub OAuth or dev-login).
Host        a dynamic label, e.g. "alice" -> alice.<base_domain>. Owned by a User.
Record      a DNS record under a Host: (sub, rtype, content). sub="@" is the apex.
Token       an update credential. Scoped to one Host or account-wide (host_id NULL).
AuditEvent  an append-only log of security-relevant actions.

Wildcard behaviour and _acme-challenge placement are handled in the resolver
(dnsserver.py), not here — this module is pure storage.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import secrets

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base

RECORD_TYPES = ("A", "AAAA", "TXT")


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    provider: Mapped[str] = mapped_column(String(32), default="dev")  # "github" | "dev"
    provider_id: Mapped[str] = mapped_column(String(128), default="")
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    email: Mapped[str] = mapped_column(String(255), default="")
    is_admin: Mapped[bool] = mapped_column(Boolean, default=False)
    is_banned: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    hosts: Mapped[list["Host"]] = relationship(back_populates="owner", cascade="all, delete-orphan")
    tokens: Mapped[list["Token"]] = relationship(back_populates="owner", cascade="all, delete-orphan")


class Host(Base):
    __tablename__ = "hosts"

    id: Mapped[int] = mapped_column(primary_key=True)
    # The label only, lowercased, e.g. "alice". FQDN = f"{name}.{base_domain}".
    name: Mapped[str] = mapped_column(String(63), unique=True, index=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    disabled: Mapped[bool] = mapped_column(Boolean, default=False)  # abuse takedown
    disabled_reason: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
    last_update_ip: Mapped[str] = mapped_column(String(64), default="")

    owner: Mapped["User"] = relationship(back_populates="hosts")
    records: Mapped[list["Record"]] = relationship(
        back_populates="host", cascade="all, delete-orphan"
    )
    tokens: Mapped[list["Token"]] = relationship(back_populates="host", cascade="all, delete-orphan")


class Record(Base):
    __tablename__ = "records"
    __table_args__ = (UniqueConstraint("host_id", "sub", "rtype", "content", name="uq_record"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("hosts.id", ondelete="CASCADE"), index=True)
    # Relative label under the host FQDN. "@" == apex. "_acme-challenge" for ACME.
    sub: Mapped[str] = mapped_column(String(63), default="@")
    rtype: Mapped[str] = mapped_column(String(8))  # A | AAAA | TXT
    content: Mapped[str] = mapped_column(Text)
    ttl: Mapped[int] = mapped_column(Integer, default=60)
    updated_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    host: Mapped["Host"] = relationship(back_populates="records")


class Token(Base):
    __tablename__ = "tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    # NULL host_id == account-wide token (can update any of the owner's hosts).
    host_id: Mapped[int | None] = mapped_column(
        ForeignKey("hosts.id", ondelete="CASCADE"), nullable=True, index=True
    )
    name: Mapped[str] = mapped_column(String(64), default="default")
    # We store only a SHA-256 of the secret; the plaintext is shown once.
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_used_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    owner: Mapped["User"] = relationship(back_populates="tokens")
    host: Mapped["Host | None"] = relationship(back_populates="tokens")

    @staticmethod
    def hash_secret(secret: str) -> str:
        return hashlib.sha256(secret.encode("utf-8")).hexdigest()

    @classmethod
    def new_secret(cls) -> str:
        # URL-safe, ~43 chars, 32 bytes of entropy.
        return secrets.token_urlsafe(32)


class AuditEvent(Base):
    __tablename__ = "audit_events"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id"), nullable=True, index=True)
    host: Mapped[str] = mapped_column(String(63), default="")
    action: Mapped[str] = mapped_column(String(48))
    detail: Mapped[str] = mapped_column(String(255), default="")
    ip: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class Comment(Base):
    """A public comment on a blog post. Anonymous (display name only), posted
    immediately but rate-limited + honeypot-guarded; admins can hide/delete.
    Bodies are rendered escaped (Jinja autoescape) — never trusted as HTML."""
    __tablename__ = "comments"

    id: Mapped[int] = mapped_column(primary_key=True)
    post_slug: Mapped[str] = mapped_column(String(80), index=True)
    author: Mapped[str] = mapped_column(String(40))
    body: Mapped[str] = mapped_column(Text)
    ip: Mapped[str] = mapped_column(String(64), default="")
    hidden: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class AbuseFlag(Base):
    """A name surfaced for human review by automated abuse detection.

    Advisory only — nothing is auto-disabled. An admin reviews and decides.
    """
    __tablename__ = "abuse_flags"

    id: Mapped[int] = mapped_column(primary_key=True)
    host: Mapped[str] = mapped_column(String(63), index=True)   # the label
    source: Mapped[str] = mapped_column(String(32), default="safebrowsing")
    threat: Mapped[str] = mapped_column(String(48), default="")  # e.g. SOCIAL_ENGINEERING
    detail: Mapped[str] = mapped_column(String(255), default="")  # the matched URL
    resolved: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
