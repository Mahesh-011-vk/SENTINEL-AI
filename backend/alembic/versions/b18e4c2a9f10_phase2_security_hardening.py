"""phase2_security_hardening

Revision ID: b18e4c2a9f10
Revises: a074f0fe27d0
Create Date: 2026-12-06 04:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = 'b18e4c2a9f10'
down_revision: Union[str, Sequence[str], None] = 'a074f0fe27d0'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("ALTER TYPE scannername ADD VALUE IF NOT EXISTS 'API_SPEC_AUDIT'")

    op.create_table(
        'token_revocations',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('jti', sa.String(length=64), nullable=False),
        sa.Column('user_id', sa.String(length=36), nullable=False),
        sa.Column('token_type', sa.String(length=20), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('revoked_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['user_id'], ['users.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_token_revocations_jti'), 'token_revocations', ['jti'], unique=True)
    op.create_index(op.f('ix_token_revocations_user_id'), 'token_revocations', ['user_id'], unique=False)


def downgrade() -> None:
    op.drop_index(op.f('ix_token_revocations_user_id'), table_name='token_revocations')
    op.drop_index(op.f('ix_token_revocations_jti'), table_name='token_revocations')
    op.drop_table('token_revocations')
