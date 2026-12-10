"""AIR-sec host commands: what the broker asked a host executor to do, and what it answered."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from .base import Base, TenantMixin, UTCDateTime, uid, utcnow

HOST_COMMAND_STATUSES = ('queued', 'delivered', 'succeeded', 'failed', 'expired', 'late')  # late: answered after the broker gave up


class HostCommand(TenantMixin, Base):
    __tablename__ = 'host_commands'
    __table_args__ = (Index('ix_host_commands_tenant_host_status', 'tenant_id', 'host', 'status'),
                      Index('ix_host_commands_request', 'tenant_id', 'action_request_id'))
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=uid)
    host: Mapped[str] = mapped_column(String(120))
    action: Mapped[str] = mapped_column(String(80))
    mode: Mapped[str] = mapped_column(String(12), default='execute')  # dry_run | execute | rollback
    params_json: Mapped[str] = mapped_column(Text, default='{}')
    nonce: Mapped[str] = mapped_column(String(64))
    signature: Mapped[str] = mapped_column(String(64))
    issued_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=utcnow)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())
    status: Mapped[str] = mapped_column(String(12), default='queued')
    action_request_id: Mapped[str] = mapped_column(String(36), default='')
    result_json: Mapped[str] = mapped_column(Text, default='{}')
    delivered_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
    completed_at: Mapped[datetime | None] = mapped_column(UTCDateTime())
