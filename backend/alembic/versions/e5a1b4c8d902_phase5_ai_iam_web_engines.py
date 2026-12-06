"""phase5_ai_iam_web_engines

Revision ID: e5a1b4c8d902
Revises: d93f7b2c4e18
Create Date: 2026-12-06 04:30:00.000000

"""
from typing import Sequence, Union
from alembic import op


revision: str = 'e5a1b4c8d902'
down_revision: Union[str, Sequence[str], None] = 'd93f7b2c4e18'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for val in ("AI_SECURITY_AUDIT", "IAM_AUDIT", "WEB_ACTIVE_AUDIT"):
            op.execute(f"ALTER TYPE scannername ADD VALUE IF NOT EXISTS '{val}'")


def downgrade() -> None:
    # PostgreSQL enum value removals require type recreation; intentionally no-op
    pass
