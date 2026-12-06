"""universal_website_assessment

Revision ID: g1d5e9c2a401
Revises: f8c3a9d1e204
Create Date: 2026-12-06 05:00:00.000000

"""
from typing import Sequence, Union
from alembic import op
import sqlalchemy as sa


revision: str = 'g1d5e9c2a401'
down_revision: Union[str, Sequence[str], None] = 'f8c3a9d1e204'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for val in ("WEBSITE_PASSIVE", "NUCLEI", "TESTSSL", "NMAP"):
            op.execute(f"ALTER TYPE scannername ADD VALUE IF NOT EXISTS '{val}'")

    # Add finding provenance/evidence fields safely
    op.add_column('findings', sa.Column('detection_method', sa.String(length=50), nullable=True))
    op.add_column('findings', sa.Column('validation_status', sa.String(length=40), nullable=True))
    op.add_column('findings', sa.Column('confidence', sa.String(length=20), nullable=True))
    op.add_column('findings', sa.Column('affected_url', sa.String(length=2048), nullable=True))
    op.add_column('findings', sa.Column('http_evidence_json', sa.JSON(), nullable=True))
    op.add_column('findings', sa.Column('business_impact', sa.Text(), nullable=True))
    op.add_column('findings', sa.Column('technical_impact', sa.Text(), nullable=True))
    op.add_column('findings', sa.Column('remediation_guidance', sa.Text(), nullable=True))
    op.add_column('findings', sa.Column('references_json', sa.JSON(), nullable=True))

    op.create_table(
        'website_targets',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('asset_id', sa.String(length=36), nullable=False),
        sa.Column('url', sa.String(length=2048), nullable=False),
        sa.Column('canonical_origin', sa.String(length=512), nullable=False),
        sa.Column('hostname', sa.String(length=255), nullable=False),
        sa.Column('display_name', sa.String(length=255), nullable=False),
        sa.Column('business_description', sa.Text(), nullable=True),
        sa.Column('created_by_id', sa.String(length=36), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['asset_id'], ['assets.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['created_by_id'], ['users.id']),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_website_targets_asset_id'), 'website_targets', ['asset_id'], unique=False)
    op.create_index(op.f('ix_website_targets_canonical_origin'), 'website_targets', ['canonical_origin'], unique=False)
    op.create_index(op.f('ix_website_targets_hostname'), 'website_targets', ['hostname'], unique=False)
    op.create_index(op.f('ix_website_targets_project_id'), 'website_targets', ['project_id'], unique=False)
    op.create_index(op.f('ix_website_targets_tenant_id'), 'website_targets', ['tenant_id'], unique=False)

    op.create_table(
        'target_ownership_verifications',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('website_target_id', sa.String(length=36), nullable=False),
        sa.Column('asset_id', sa.String(length=36), nullable=False),
        sa.Column(
            'verification_method',
            sa.Enum('DNS_TXT', 'HTTP_WELL_KNOWN', 'GITHUB_INTEGRATION', 'ADMIN_ATTESTATION', name='ownershipverificationmethod'),
            nullable=False,
        ),
        sa.Column('challenge_token', sa.String(length=128), nullable=False),
        sa.Column('verification_target', sa.String(length=1024), nullable=False),
        sa.Column(
            'status',
            sa.Enum('PENDING', 'VERIFIED', 'FAILED', 'EXPIRED', name='ownershipverificationstatus'),
            nullable=False,
        ),
        sa.Column('verified_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('verified_by_id', sa.String(length=36), nullable=True),
        sa.Column('evidence_detail', sa.Text(), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['asset_id'], ['assets.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['verified_by_id'], ['users.id']),
        sa.ForeignKeyConstraint(['website_target_id'], ['website_targets.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_target_ownership_verifications_asset_id'), 'target_ownership_verifications', ['asset_id'], unique=False)
    op.create_index(op.f('ix_target_ownership_verifications_tenant_id'), 'target_ownership_verifications', ['tenant_id'], unique=False)
    op.create_index(op.f('ix_target_ownership_verifications_website_target_id'), 'target_ownership_verifications', ['website_target_id'], unique=False)

    op.create_table(
        'website_assessments',
        sa.Column('id', sa.String(length=36), nullable=False),
        sa.Column('tenant_id', sa.String(length=36), nullable=False),
        sa.Column('project_id', sa.String(length=36), nullable=False),
        sa.Column('website_target_id', sa.String(length=36), nullable=False),
        sa.Column('asset_id', sa.String(length=36), nullable=False),
        sa.Column('scan_job_id', sa.String(length=36), nullable=False),
        sa.Column('triggered_by_id', sa.String(length=36), nullable=False),
        sa.Column(
            'assessment_type',
            sa.Enum('PUBLIC_PASSIVE', 'AUTHORIZED', name='websiteassessmenttype'),
            nullable=False,
        ),
        sa.Column(
            'scan_profile',
            sa.Enum('PASSIVE', 'STANDARD', 'ADVANCED', name='websitescanprofile'),
            nullable=False,
        ),
        sa.Column('authorization_state', sa.String(length=50), nullable=False),
        sa.Column('verification_id', sa.String(length=36), nullable=True),
        sa.Column('scope_json', sa.JSON(), nullable=True),
        sa.Column('encrypted_credentials_blob', sa.Text(), nullable=True),
        sa.Column('category_matrix_json', sa.JSON(), nullable=True),
        sa.Column('coverage_json', sa.JSON(), nullable=True),
        sa.Column('posture_summary_json', sa.JSON(), nullable=True),
        sa.Column('kill_switched', sa.Boolean(), nullable=False),
        sa.Column('started_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('completed_at', sa.DateTime(timezone=True), nullable=True),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('updated_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['asset_id'], ['assets.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['project_id'], ['projects.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['scan_job_id'], ['scan_jobs.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['tenant_id'], ['tenants.id'], ondelete='CASCADE'),
        sa.ForeignKeyConstraint(['triggered_by_id'], ['users.id']),
        sa.ForeignKeyConstraint(['verification_id'], ['target_ownership_verifications.id'], ondelete='SET NULL'),
        sa.ForeignKeyConstraint(['website_target_id'], ['website_targets.id'], ondelete='CASCADE'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.create_index(op.f('ix_website_assessments_asset_id'), 'website_assessments', ['asset_id'], unique=False)
    op.create_index(op.f('ix_website_assessments_project_id'), 'website_assessments', ['project_id'], unique=False)
    op.create_index(op.f('ix_website_assessments_scan_job_id'), 'website_assessments', ['scan_job_id'], unique=False)
    op.create_index(op.f('ix_website_assessments_tenant_id'), 'website_assessments', ['tenant_id'], unique=False)
    op.create_index(op.f('ix_website_assessments_website_target_id'), 'website_assessments', ['website_target_id'], unique=False)

    if bind.dialect.name == "postgresql":
        for tbl in ("website_targets", "target_ownership_verifications", "website_assessments"):
            op.execute(f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY")
            op.execute(
                f"CREATE POLICY {tbl}_tenant_isolation ON {tbl} "
                f"USING (tenant_id = current_setting('app.current_tenant_id', true))"
            )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        for tbl in ("website_assessments", "target_ownership_verifications", "website_targets"):
            op.execute(f"DROP POLICY IF EXISTS {tbl}_tenant_isolation ON {tbl}")
            op.execute(f"ALTER TABLE {tbl} DISABLE ROW LEVEL SECURITY")

    op.drop_index(op.f('ix_website_assessments_website_target_id'), table_name='website_assessments')
    op.drop_index(op.f('ix_website_assessments_tenant_id'), table_name='website_assessments')
    op.drop_index(op.f('ix_website_assessments_scan_job_id'), table_name='website_assessments')
    op.drop_index(op.f('ix_website_assessments_project_id'), table_name='website_assessments')
    op.drop_index(op.f('ix_website_assessments_asset_id'), table_name='website_assessments')
    op.drop_table('website_assessments')

    op.drop_index(op.f('ix_target_ownership_verifications_website_target_id'), table_name='target_ownership_verifications')
    op.drop_index(op.f('ix_target_ownership_verifications_tenant_id'), table_name='target_ownership_verifications')
    op.drop_index(op.f('ix_target_ownership_verifications_asset_id'), table_name='target_ownership_verifications')
    op.drop_table('target_ownership_verifications')

    op.drop_index(op.f('ix_website_targets_tenant_id'), table_name='website_targets')
    op.drop_index(op.f('ix_website_targets_project_id'), table_name='website_targets')
    op.drop_index(op.f('ix_website_targets_hostname'), table_name='website_targets')
    op.drop_index(op.f('ix_website_targets_canonical_origin'), table_name='website_targets')
    op.drop_index(op.f('ix_website_targets_asset_id'), table_name='website_targets')
    op.drop_table('website_targets')

    for col in (
        'references_json',
        'remediation_guidance',
        'technical_impact',
        'business_impact',
        'http_evidence_json',
        'affected_url',
        'confidence',
        'validation_status',
        'detection_method',
    ):
        op.drop_column('findings', col)
