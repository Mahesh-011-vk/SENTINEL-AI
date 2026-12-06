"""phase4_discovery_intel_modes

Revision ID: d93f7b2c4e18
Revises: c42d9a1e3b77
Create Date: 2026-12-06 04:20:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = 'd93f7b2c4e18'
down_revision: Union[str, Sequence[str], None] = 'c42d9a1e3b77'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("CREATE TYPE assessmentmode AS ENUM ('BLACK_BOX', 'GRAY_BOX', 'WHITE_BOX', 'CONTINUOUS')")
        for val in ("GRAPHQL_API_AUDIT", "IAC_AUDIT", "DISCOVERY_ENGINE"):
            op.execute(f"ALTER TYPE scannername ADD VALUE IF NOT EXISTS '{val}'")

    op.add_column(
        'scan_jobs',
        sa.Column(
            'assessment_mode',
            sa.Enum('BLACK_BOX', 'GRAY_BOX', 'WHITE_BOX', 'CONTINUOUS', name='assessmentmode'),
            nullable=False,
            server_default='WHITE_BOX',
        ),
    )
    op.add_column('scan_jobs', sa.Column('coverage_summary_json', sa.JSON(), nullable=True))

    op.create_table(
        'asset_components',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('asset_id', sa.String(length=36), nullable=False),
        sa.Column('component_type', sa.String(length=50), nullable=False),
        sa.Column('name', sa.String(length=255), nullable=False),
        sa.Column('version', sa.String(length=100), nullable=True),
        sa.Column('ecosystem', sa.String(length=50), nullable=True),
        sa.Column('purl', sa.String(length=512), nullable=True),
        sa.Column('source_file', sa.String(length=512), nullable=True),
        sa.Column('discovery_mode', sa.String(length=30), nullable=False),
        sa.Column('metadata_json', sa.JSON(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['asset_id'], ['assets.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_asset_components_asset_id'), 'asset_components', ['asset_id'], unique=False)
    op.create_index(op.f('ix_asset_components_component_type'), 'asset_components', ['component_type'], unique=False)
    op.create_index(op.f('ix_asset_components_name'), 'asset_components', ['name'], unique=False)
    op.create_index(op.f('ix_asset_components_project_id'), 'asset_components', ['project_id'], unique=False)

    op.create_table(
        'vulnerability_intel',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('cve_id', sa.String(length=50), nullable=False),
        sa.Column('osv_id', sa.String(length=100), nullable=True),
        sa.Column('cvss_v3_score', sa.Float(), nullable=True),
        sa.Column('cvss_v3_vector', sa.String(length=120), nullable=True),
        sa.Column('epss_score', sa.Float(), nullable=True),
        sa.Column('epss_percentile', sa.Float(), nullable=True),
        sa.Column('is_kev', sa.Boolean(), nullable=False),
        sa.Column('kev_date_added', sa.String(length=30), nullable=True),
        sa.Column('kev_due_date', sa.String(length=30), nullable=True),
        sa.Column('exploit_available', sa.Boolean(), nullable=False),
        sa.Column('source_name', sa.String(length=100), nullable=False),
        sa.Column('source_url', sa.String(length=512), nullable=True),
        sa.Column('summary', sa.Text(), nullable=True),
        sa.Column('fetched_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_vulnerability_intel_cve_id'), 'vulnerability_intel', ['cve_id'], unique=True)
    op.create_index(op.f('ix_vulnerability_intel_is_kev'), 'vulnerability_intel', ['is_kev'], unique=False)
    op.create_index(op.f('ix_vulnerability_intel_osv_id'), 'vulnerability_intel', ['osv_id'], unique=False)

    op.create_table(
        'finding_relationships',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('source_finding_id', sa.String(length=36), nullable=False),
        sa.Column('target_finding_id', sa.String(length=36), nullable=False),
        sa.Column('relationship_type', sa.String(length=50), nullable=False),
        sa.Column('confidence', sa.Float(), nullable=False),
        sa.Column('rationale', sa.Text(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['source_finding_id'], ['findings.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['target_finding_id'], ['findings.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_finding_relationships_project_id'), 'finding_relationships', ['project_id'], unique=False)
    op.create_index(op.f('ix_finding_relationships_relationship_type'), 'finding_relationships', ['relationship_type'], unique=False)
    op.create_index(op.f('ix_finding_relationships_source_finding_id'), 'finding_relationships', ['source_finding_id'], unique=False)
    op.create_index(op.f('ix_finding_relationships_target_finding_id'), 'finding_relationships', ['target_finding_id'], unique=False)

    if bind.dialect.name == "postgresql":
        for table in ("asset_components", "finding_relationships"):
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


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for table in ("finding_relationships", "asset_components"):
            op.execute(f"DROP POLICY IF EXISTS tenant_isolation_{table} ON {table}")
            op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")

    op.drop_index(op.f('ix_finding_relationships_target_finding_id'), table_name='finding_relationships')
    op.drop_index(op.f('ix_finding_relationships_source_finding_id'), table_name='finding_relationships')
    op.drop_index(op.f('ix_finding_relationships_relationship_type'), table_name='finding_relationships')
    op.drop_index(op.f('ix_finding_relationships_project_id'), table_name='finding_relationships')
    op.drop_table('finding_relationships')

    op.drop_index(op.f('ix_vulnerability_intel_osv_id'), table_name='vulnerability_intel')
    op.drop_index(op.f('ix_vulnerability_intel_is_kev'), table_name='vulnerability_intel')
    op.drop_index(op.f('ix_vulnerability_intel_cve_id'), table_name='vulnerability_intel')
    op.drop_table('vulnerability_intel')

    op.drop_index(op.f('ix_asset_components_project_id'), table_name='asset_components')
    op.drop_index(op.f('ix_asset_components_name'), table_name='asset_components')
    op.drop_index(op.f('ix_asset_components_component_type'), table_name='asset_components')
    op.drop_index(op.f('ix_asset_components_asset_id'), table_name='asset_components')
    op.drop_table('asset_components')

    op.drop_column('scan_jobs', 'coverage_summary_json')
    op.drop_column('scan_jobs', 'assessment_mode')
    if bind.dialect.name == "postgresql":
        op.execute("DROP TYPE IF EXISTS assessmentmode")
