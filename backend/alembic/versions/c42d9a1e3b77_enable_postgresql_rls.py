"""enable_postgresql_rls

Revision ID: c42d9a1e3b77
Revises: b18e4c2a9f10
Create Date: 2026-12-06 04:10:00.000000

"""
from typing import Sequence, Union
from alembic import op


revision: str = 'c42d9a1e3b77'
down_revision: Union[str, Sequence[str], None] = 'b18e4c2a9f10'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    # Direct tenant_id tables
    for table in ("projects", "audit_logs"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table} ON {table}
                FOR ALL
                USING (
                    current_setting('app.current_tenant_id', true) = '__SUPERADMIN__'
                    OR tenant_id = current_setting('app.current_tenant_id', true)
                )
            """
        )

    # Project-scoped child tables
    for table in ("assets", "scan_jobs", "findings", "reports"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(
            f"""
            CREATE POLICY tenant_isolation_{table} ON {table}
                FOR ALL
                USING (
                    current_setting('app.current_tenant_id', true) = '__SUPERADMIN__'
                    OR project_id IN (
                        SELECT id FROM projects
                        WHERE tenant_id = current_setting('app.current_tenant_id', true)
                    )
                )
            """
        )

    # Finding-scoped child table
    op.execute("ALTER TABLE remediation_records ENABLE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY tenant_isolation_remediation_records ON remediation_records
            FOR ALL
            USING (
                current_setting('app.current_tenant_id', true) = '__SUPERADMIN__'
                OR finding_id IN (
                    SELECT f.id FROM findings f
                    JOIN projects p ON p.id = f.project_id
                    WHERE p.tenant_id = current_setting('app.current_tenant_id', true)
                )
            )
        """
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name != "postgresql":
        return

    op.execute("DROP POLICY IF EXISTS tenant_isolation_remediation_records ON remediation_records")
    op.execute("ALTER TABLE remediation_records DISABLE ROW LEVEL SECURITY")

    for table in ("reports", "findings", "scan_jobs", "assets"):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation_{table} ON {table}")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")

    for table in ("audit_logs", "projects"):
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation_{table} ON {table}")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
