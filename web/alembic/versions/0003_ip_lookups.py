"""IP address lookups

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-09 10:00:00
"""
from alembic import op
import sqlalchemy as sa


revision = '0003'
down_revision = '0002'
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        'ip_lookups',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('user_id', sa.Integer(), nullable=False),
        sa.Column('ip', sa.String(length=64), nullable=False),
        sa.Column('status', sa.String(length=16), nullable=False),
        sa.Column('from_cache', sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column('result_json', sa.Text(), nullable=False),
        sa.Column('error', sa.Text(), nullable=False),
        sa.Column('claimed_by', sa.String(length=64), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('started_at', sa.DateTime(), nullable=True),
        sa.Column('finished_at', sa.DateTime(), nullable=True),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index('ix_ip_lookups_user_id', 'ip_lookups', ['user_id'])
    op.create_index('ix_ip_lookups_status_id', 'ip_lookups', ['status', 'id'])
    op.create_index('ix_ip_lookups_ip_created', 'ip_lookups', ['ip', 'created_at'])


def downgrade() -> None:
    op.drop_index('ix_ip_lookups_ip_created', table_name='ip_lookups')
    op.drop_index('ix_ip_lookups_status_id', table_name='ip_lookups')
    op.drop_index('ix_ip_lookups_user_id', table_name='ip_lookups')
    op.drop_table('ip_lookups')
