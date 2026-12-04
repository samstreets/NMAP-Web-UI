"""two-stage scans

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-04 10:00:00
"""
from alembic import op
import sqlalchemy as sa


revision = '0002'
down_revision = '0001'
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table('exits') as b:
        b.add_column(sa.Column('full_scan', sa.Boolean(), nullable=False, server_default=sa.false()))
    with op.batch_alter_table('scans') as b:
        b.add_column(sa.Column('two_stage', sa.Boolean(), nullable=False, server_default=sa.false()))
        b.add_column(sa.Column('stage2_extra_ports', sa.String(length=1024), nullable=False, server_default=''))
    with op.batch_alter_table('scan_jobs') as b:
        b.add_column(sa.Column('stage', sa.Integer(), nullable=False, server_default='1'))
        b.add_column(sa.Column('port_override', sa.Text(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table('scan_jobs') as b:
        b.drop_column('port_override')
        b.drop_column('stage')
    with op.batch_alter_table('scans') as b:
        b.drop_column('stage2_extra_ports')
        b.drop_column('two_stage')
    with op.batch_alter_table('exits') as b:
        b.drop_column('full_scan')
