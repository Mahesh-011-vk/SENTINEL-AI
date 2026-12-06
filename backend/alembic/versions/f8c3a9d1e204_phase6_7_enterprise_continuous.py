"""phase6_7_enterprise_continuous

Revision ID: f8c3a9d1e204
Revises: e5a1b4c8d902
Create Date: 2026-12-06 04:45:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = 'f8c3a9d1e204'
down_revision: Union[str, Sequence[str], None] = 'e5a1b4c8d902'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for val in ("MOBILE_APP", "CLOUD_INFRA", "DATABASE"):
            op.execute(f"ALTER TYPE assettype ADD VALUE IF NOT EXISTS '{val}'")
        for val in ("MOBILE_AUDIT", "CLOUD_INFRA_AUDIT", "DATABASE_AUDIT"):
            op.execute(f"ALTER TYPE scannername ADD VALUE IF NOT EXISTS '{val}'")

    op.create_table(
        'policy_definitions',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('max_critical_findings', sa.Integer(), nullable=False),
        sa.Column('max_high_findings', sa.Integer(), nullable=False),
        sa.Column('max_risk_score', sa.Float(), nullable=False),
        sa.Column('allow_unresolved_secrets', sa.Boolean(), nullable=False),
        sa.Column('max_cvss_threshold', sa.Float(), nullable=False),
        sa.Column('enforce_production_tls', sa.Boolean(), nullable=False),
        sa.Column('is_active', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_policy_definitions_project_id'), 'policy_definitions', ['project_id'], unique=False)
    op.create_index(op.f('ix_policy_definitions_tenant_id'), 'policy_definitions', ['tenant_id'], unique=False)

    op.create_table(
        'scan_schedules',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('asset_id', sa.String(length=36), nullable=False),
        sa.Column('scan_type', sa.String(length=30), nullable=False),
        sa.Column('assessment_mode', sa.String(length=30), nullable=False),
        sa.Column('cron_expression', sa.String(length=100), nullable=False),
        sa.Column('is_active', sa.Boolean(), nullable=False),
        sa.Column('last_run_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['asset_id'], ['assets.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_scan_schedules_asset_id'), 'scan_schedules', ['asset_id'], unique=False)
    op.create_index(op.f('ix_scan_schedules_project_id'), 'scan_schedules', ['project_id'], unique=False)
    op.create_index(op.f('ix_scan_schedules_tenant_id'), 'scan_schedules', ['tenant_id'], unique=False)

    op.create_table(
        'integration_configs',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('provider', sa.String(length=50), nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('endpoint_url', sa.String(length=1024), nullable=True),
        sa.Column('webhook_secret', sa.String(length=255), nullable=True),
        sa.Column('config_json', sa.JSON(), nullable=True),
        sa.Column('is_active', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_integration_configs_provider'), 'integration_configs', ['provider'], unique=False)
    op.create_index(op.f('ix_integration_configs_tenant_id'), 'integration_configs', ['tenant_id'], unique=False)

    op.create_table(
        'posture_snapshots',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('total_findings', sa.Integer(), nullable=False),
        sa.Column('critical_count', sa.Integer(), nullable=False),
        sa.Column('high_count', sa.Integer(), nullable=False),
        sa.Column('medium_count', sa.Integer(), nullable=False),
        sa.Column('low_count', sa.Integer(), nullable=False),
        sa.Column('avg_risk_score', sa.Float(), nullable=False),
        sa.Column('policy_status', sa.String(length=30), nullable=False),
        sa.Column('captured_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_posture_snapshots_captured_at'), 'posture_snapshots', ['captured_at'], unique=False)
    op.create_index(op.f('ix_posture_snapshots_project_id'), 'posture_snapshots', ['project_id'], unique=False)
    op.create_index(op.f('ix_posture_snapshots_tenant_id'), 'posture_snapshots', ['tenant_id'], unique=False)

    op.create_table(
        'notification_events',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=True),
        sa.Column('severity', sa.String(length=30), nullable=False),
        sa.Column('channel', sa.String(length=50), nullable=False),
        sa.Column('title', sa.String(length=255), nullable=False),
        sa.Column('message', sa.Text(), nullable=False),
        sa.Column('is_read', sa.Boolean(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_notification_events_project_id'), 'notification_events', ['project_id'], unique=False)
    op.create_index(op.f('ix_notification_events_tenant_id'), 'notification_events', ['tenant_id'], unique=False)

    if bind.dialect.name == "postgresql":
        for table in ("policy_definitions", "scan_schedules", "integration_configs", "posture_snapshots", "notification_events"):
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


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in ("notification_events", "posture_snapshots", "integration_configs", "scan_schedules", "policy_definitions"):
            op.execute(f"DROP POLICY IF EXISTS tenant_isolation_{table} ON {table}")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")

    op.drop_table('notification_events')
    op.drop_table('posture_snapshots')
    op.drop_table('integration_configs')
    op.drop_table('scan_schedules')
    op.drop_table('policy_definitions')
