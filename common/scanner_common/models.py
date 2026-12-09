"""SQLAlchemy models. All timestamps are naive UTC."""
from __future__ import annotations

import datetime as dt
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    false as sa_false,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


ROLE_ADMIN = "admin"
ROLE_USER = "user"


class User(Base):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[str] = mapped_column(String(16), nullable=False, default=ROLE_USER)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    totp_secret_enc: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    totp_last_step: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    last_login_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    # Random WebAuthn user handle (stable per account, so a re-registered passkey replaces the old one
    # on the authenticator); created when the first passkey is added.
    webauthn_user_id: Mapped[Optional[bytes]] = mapped_column(LargeBinary, nullable=True, unique=True, index=True)

    recovery_codes: Mapped[list["RecoveryCode"]] = relationship(back_populates="user", cascade="all, delete-orphan", passive_deletes=True)
    passkeys: Mapped[list["Passkey"]] = relationship(back_populates="user", cascade="all, delete-orphan", passive_deletes=True)

    @property
    def is_admin(self) -> bool:
        return self.role == ROLE_ADMIN


class RecoveryCode(Base):
    __tablename__ = "recovery_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    code_hash: Mapped[str] = mapped_column(String(128), nullable=False)
    used_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    user: Mapped[User] = relationship(back_populates="recovery_codes")


class Passkey(Base):
    """A WebAuthn credential (passkey). Only the public key is stored."""

    __tablename__ = "passkeys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    credential_id: Mapped[bytes] = mapped_column(LargeBinary, unique=True, nullable=False)
    public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sign_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    transports: Mapped[str] = mapped_column(String(128), nullable=False, default="")  # comma separated
    backed_up: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    name: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    last_used_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)

    user: Mapped[User] = relationship(back_populates="passkeys")


class WebAuthnChallenge(Base):
    """A single-use WebAuthn challenge, bound to the browser that asked for it."""

    __tablename__ = "webauthn_challenges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    purpose: Mapped[str] = mapped_column(String(16), nullable=False)  # login | register
    challenge: Mapped[bytes] = mapped_column(LargeBinary, unique=True, nullable=False)
    binding: Mapped[str] = mapped_column(String(64), nullable=False)  # sha256 of the cookie it was issued to
    user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, index=True)


SESSION_PENDING = "pending_2fa"
SESSION_ACTIVE = "active"


class UserSession(Base):
    __tablename__ = "sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    csrf_token: Mapped[str] = mapped_column(String(64), nullable=False)
    stage: Mapped[str] = mapped_column(String(16), nullable=False)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    last_seen_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    expires_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False)  # absolute expiry
    ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    user_agent: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    revoked_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)

    user: Mapped[User] = relationship()


class LoginAttempt(Base):
    __tablename__ = "login_attempts"
    __table_args__ = (
        Index("ix_login_attempts_user_at", "username", "at"),
        Index("ix_login_attempts_ip_at", "ip", "at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # password | totp
    username: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    success: Mapped[bool] = mapped_column(Boolean, nullable=False)
    at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)
    actor_user_id: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    actor_name: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    target_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    detail: Mapped[str] = mapped_column(Text, nullable=False, default="")
    ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")


class KeyValue(Base):
    """Small key/value store (e.g. the hashed one-time setup token)."""

    __tablename__ = "app_kv"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False)


EXIT_WIREGUARD = "wireguard"
EXIT_OPENVPN = "openvpn"
EXIT_PROXY = "proxy"
EXIT_DIRECT = "direct"  # built-in: the worker container's own internet connection (no VPN/proxy)
EXIT_TYPES = (EXIT_WIREGUARD, EXIT_OPENVPN, EXIT_PROXY)  # types users can create
VIS_PRIVATE = "private"
VIS_SHARED = "shared"


class Exit(Base):
    __tablename__ = "exits"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    notes: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    type: Mapped[str] = mapped_column(String(16), nullable=False)
    visibility: Mapped[str] = mapped_column(String(16), nullable=False, default=VIS_PRIVATE)
    config_enc: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    preview_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # masked, no secrets
    # Always scan the scan's full port selection, even in a two-stage scan (stage 1, alongside Direct).
    # For exits you control (e.g. a VPN to your own router) that won't block you for port scanning.
    full_scan: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=sa_false())
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow)

    last_test_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    last_test_ok: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    last_test_ip: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    last_test_country: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    last_test_country_code: Mapped[Optional[str]] = mapped_column(String(8), nullable=True)
    last_test_asn: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    last_test_same_as_host: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    last_test_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    owner: Mapped[User] = relationship()


SCAN_QUEUED = "queued"
SCAN_RUNNING = "running"
SCAN_DONE = "done"
SCAN_PARTIAL = "partial"
SCAN_FAILED = "failed"
SCAN_CANCELLED = "cancelled"


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    target_ip: Mapped[str] = mapped_column(String(64), nullable=False)
    port_preset: Mapped[str] = mapped_column(String(16), nullable=False)  # all | top1000 | custom
    custom_ports: Mapped[str] = mapped_column(String(1024), nullable=False, default="")
    timing: Mapped[str] = mapped_column(String(4), nullable=False, default="T4")
    service_detection: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    udp: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    timeout_s: Mapped[int] = mapped_column(Integer, nullable=False)
    ack_permission: Mapped[bool] = mapped_column(Boolean, nullable=False)
    ack_text: Mapped[str] = mapped_column(String(255), nullable=False)
    ack_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False)
    ack_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default=SCAN_QUEUED)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    # Two-stage: the Direct exit scans first; the other exits then check only the TCP ports Direct
    # found open plus stage2_extra_ports (a port list), so VPN/proxy exits send very little traffic.
    two_stage: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=sa_false())
    stage2_extra_ports: Mapped[str] = mapped_column(String(1024), nullable=False, default="", server_default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)
    finished_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)

    user: Mapped[User] = relationship()
    jobs: Mapped[list["ScanJob"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", passive_deletes=True, order_by="ScanJob.id"
    )


JOB_SCAN = "scan"
JOB_TEST = "test"

JOB_QUEUED = "queued"
JOB_RUNNING = "running"
JOB_DONE = "done"
JOB_FAILED = "failed"
JOB_CANCELLED = "cancelled"
JOB_TIMEOUT = "timeout"
JOB_WAITING = "waiting"  # stage-2 job of a two-stage scan, released once Direct (stage 1) finishes
JOB_FINAL = (JOB_DONE, JOB_FAILED, JOB_CANCELLED, JOB_TIMEOUT)


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    __table_args__ = (Index("ix_scan_jobs_status_id", "status", "id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(8), nullable=False, default=JOB_SCAN)
    scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), nullable=True, index=True)
    exit_id: Mapped[Optional[int]] = mapped_column(ForeignKey("exits.id", ondelete="SET NULL"), nullable=True, index=True)
    requested_by: Mapped[Optional[int]] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=True)
    exit_name: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    exit_type: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    exit_country: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(16), nullable=False, default=JOB_QUEUED)
    progress: Mapped[float] = mapped_column(nullable=False, default=0.0)
    claimed_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    heartbeat_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    timeout_s: Mapped[int] = mapped_column(Integer, nullable=False, default=3600)
    exit_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    host_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    warnings: Mapped[str] = mapped_column(Text, nullable=False, default="")
    summary_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")  # extraports, elapsed, cmdline
    stage: Mapped[int] = mapped_column(Integer, nullable=False, default=1, server_default="1")
    # Stage-2 jobs: the TCP port list (nmap -p syntax) set when stage 1 finished; overrides the scan's preset.
    port_override: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    started_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)

    scan: Mapped[Optional[Scan]] = relationship(back_populates="jobs")
    exit: Mapped[Optional[Exit]] = relationship()
    ports: Mapped[list["PortResult"]] = relationship(
        back_populates="job", cascade="all, delete-orphan", passive_deletes=True, order_by="PortResult.port"
    )


class JobEvent(Base):
    __tablename__ = "job_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id: Mapped[Optional[int]] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), nullable=True, index=True)
    at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)  # stage | progress | log | status
    message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    progress: Mapped[Optional[float]] = mapped_column(nullable=True)


class PortResult(Base):
    __tablename__ = "port_results"
    __table_args__ = (UniqueConstraint("job_id", "proto", "port", name="uq_port_results_job_proto_port"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), nullable=False, index=True)
    proto: Mapped[str] = mapped_column(String(8), nullable=False)
    port: Mapped[int] = mapped_column(Integer, nullable=False)
    state: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    service: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    product: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    version: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    extrainfo: Mapped[str] = mapped_column(String(255), nullable=False, default="")

    job: Mapped[ScanJob] = relationship(back_populates="ports")


LOOKUP_QUEUED = "queued"
LOOKUP_RUNNING = "running"
LOOKUP_DONE = "done"
LOOKUP_FAILED = "failed"
LOOKUP_PENDING = (LOOKUP_QUEUED, LOOKUP_RUNNING)


class IpLookup(Base):
    """An IP address lookup (geolocation, network provider, RDAP registration, reverse DNS).

    The web app queues it; the worker, which is the only container with internet access, runs it.
    """

    __tablename__ = "ip_lookups"
    __table_args__ = (Index("ix_ip_lookups_status_id", "status", "id"), Index("ix_ip_lookups_ip_created", "ip", "created_at"))

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    ip: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False, default=LOOKUP_QUEUED)
    from_cache: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, server_default=sa_false())
    result_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    error: Mapped[str] = mapped_column(Text, nullable=False, default="")
    claimed_by: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    started_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)
    finished_at: Mapped[Optional[dt.datetime]] = mapped_column(DateTime, nullable=True)

    user: Mapped[User] = relationship()
