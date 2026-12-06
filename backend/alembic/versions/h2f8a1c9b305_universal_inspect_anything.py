"""universal_inspect_anything

Revision ID: h2f8a1c9b305
Revises: g1d5e9c2a401
Create Date: 2026-12-06 20:50:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = 'h2f8a1c9b305'
down_revision: Union[str, Sequence[str], None] = 'g1d5e9c2a401'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    op.create_table(
        'universal_inspections',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('asset_id', sa.String(length=36), nullable=False),
        sa.Column('scan_job_id', sa.String(length=36), nullable=False),
        sa.Column('triggered_by_id', sa.String(length=36), nullable=False),
        sa.Column('input_kind', sa.String(length=32), nullable=False),
        sa.Column('submitted_input', sa.String(length=2048), nullable=False),
        sa.Column('detected_type', sa.String(length=64), nullable=False),
        sa.Column('inspection_mode', sa.String(length=48), nullable=False),
        sa.Column('status', sa.String(length=32), nullable=False),
        sa.Column('error_message', sa.Text(), nullable=True),
        sa.Column('application_model_json', sa.JSON(), nullable=True),
        sa.Column('planned_stages_json', sa.JSON(), nullable=True),
        sa.Column('stage_progress_json', sa.JSON(), nullable=True),
        sa.Column('scores_json', sa.JSON(), nullable=True),
        sa.Column('action_plan_json', sa.JSON(), nullable=True),
        sa.Column('coverage_json', sa.JSON(), nullable=True),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['asset_id'], ['assets.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['scan_job_id'], ['scan_jobs.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['triggered_by_id'], ['users.id']),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_universal_inspections_asset_id'), 'universal_inspections', ['asset_id'], unique=False)
    op.create_index(op.f('ix_universal_inspections_detected_type'), 'universal_inspections', ['detected_type'], unique=False)
    op.create_index(op.f('ix_universal_inspections_project_id'), 'universal_inspections', ['project_id'], unique=False)
    op.create_index(op.f('ix_universal_inspections_scan_job_id'), 'universal_inspections', ['scan_job_id'], unique=False)
    op.create_index(op.f('ix_universal_inspections_status'), 'universal_inspections', ['status'], unique=False)
    op.create_index(op.f('ix_universal_inspections_tenant_id'), 'universal_inspections', ['tenant_id'], unique=False)

    if bind.dialect.name == "postgresql":
        op.execute("ALTER TABLE universal_inspections ENABLE ROW LEVEL SECURITY")
        op.execute(
            "CREATE POLICY universal_inspections_tenant_isolation ON universal_inspections "
            "USING (tenant_id = current_setting('app.current_tenant_id', true))"
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP POLICY IF EXISTS universal_inspections_tenant_isolation ON universal_inspections")
        op.execute("ALTER TABLE universal_inspections DISABLE ROW LEVEL SECURITY")

    op.drop_index(op.f('ix_universal_inspections_tenant_id'), table_name='universal_inspections')
    op.drop_index(op.f('ix_universal_inspections_status'), table_name='universal_inspections')
    op.drop_index(op.f('ix_universal_inspections_scan_job_id'), table_name='universal_inspections')
    op.drop_index(op.f('ix_universal_inspections_project_id'), table_name='universal_inspections')
    op.drop_index(op.f('ix_universal_inspections_detected_type'), table_name='universal_inspections')
    op.drop_index(op.f('ix_universal_inspections_asset_id'), table_name='universal_inspections')
    op.drop_table('universal_inspections')
