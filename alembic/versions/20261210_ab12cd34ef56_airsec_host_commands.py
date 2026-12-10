"""AIR-sec: host_commands (signed commands for argus-sensor executors), tenant-isolated by RLS.

Revision ID: ab12cd34ef56
Revises: 09a1b2c3d4e5
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = 'ab12cd34ef56'
down_revision = '09a1b2c3d4e5'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'host_commands',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('host', sa.String(length=120), nullable=False),
        sa.Column('action', sa.String(length=80), nullable=False),
        sa.Column('mode', sa.String(length=12), nullable=False),
        sa.Column('params_json', sa.Text(), nullable=False),
        sa.Column('nonce', sa.String(length=64), nullable=False),
        sa.Column('signature', sa.String(length=64), nullable=False),
        sa.Column('issued_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('status', sa.String(length=12), nullable=False),
        sa.Column('action_request_id', sa.String(length=36), nullable=False),
        sa.Column('result_json', sa.Text(), nullable=False),
        sa.Column('delivered_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_host_commands_tenant_id', 'host_commands', ['tenant_id'])
    op.create_index('ix_host_commands_tenant_host_status', 'host_commands', ['tenant_id', 'host', 'status'])
    op.create_index('ix_host_commands_request', 'host_commands', ['tenant_id', 'action_request_id'])
    bind = op.get_bind()
    if bind.dialect.name == 'postgresql':
        op.execute(sa.text('ALTER TABLE "host_commands" ENABLE ROW LEVEL SECURITY'))
        op.execute(sa.text('DROP POLICY IF EXISTS tenant_isolation_policy ON "host_commands"'))
        op.execute(sa.text(
            'CREATE POLICY tenant_isolation_policy ON "host_commands" '
            "USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')) "
            "WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), ''))"
        ))


def downgrade():
    op.drop_index('ix_host_commands_request', table_name='host_commands')
    op.drop_index('ix_host_commands_tenant_host_status', table_name='host_commands')
    op.drop_index('ix_host_commands_tenant_id', table_name='host_commands')
    op.drop_table('host_commands')
