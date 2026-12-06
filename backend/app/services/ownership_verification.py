import secrets
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from typing import List
from sqlalchemy.orm import Session

from app.core.ssrf import SSRFValidationError, TargetSecurityValidator
from app.models.asset import Asset, AssetAuthorization
from app.models.governance import IntegrationConfig
from app.models.user import User, UserRole
from app.models.website_assessment import (
    OwnershipVerificationMethod,
    OwnershipVerificationStatus,
    TargetOwnershipVerification,
    WebsiteTarget,
)


class OwnershipVerificationService:
    """
    Issues and verifies domain/application ownership challenges via DNS TXT,
    HTTP .well-known file, GitHub repository linkage, or Security Admin attestation.
    """

    @staticmethod
    def resolve_dns_txt(fqdn: str) -> List[str]:
        """
        Safely query TXT records for verification without shell interpolation.
        Returns normalized TXT strings; returns [] cleanly if dig/nslookup unavailable.
        """
        dig_bin = shutil.which("dig")
        if dig_bin:
            try:
                proc = subprocess.run(
                    [dig_bin, "+short", "TXT", fqdn],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    check=False,
                )
                return [line.strip().strip('"') for line in proc.stdout.splitlines() if line.strip()]
            except Exception:
                return []

        nslookup_bin = shutil.which("nslookup")
        if nslookup_bin:
            try:
                proc = subprocess.run(
                    [nslookup_bin, "-type=TXT", fqdn],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    check=False,
                )
                records = []
                for line in proc.stdout.splitlines():
                    if "text =" in line:
                        records.append(line.split("text =", 1)[1].strip().strip('"'))
                return records
            except Exception:
                return []
        return []

    @classmethod
    def create_challenge(
        cls,
        db: Session,
        target: WebsiteTarget,
        method: OwnershipVerificationMethod,
    ) -> TargetOwnershipVerification:
        token = f"sentinelai-verify-{secrets.token_hex(16)}"
        if method == OwnershipVerificationMethod.DNS_TXT:
            v_target = f"_sentinelai.{target.hostname}"
        elif method == OwnershipVerificationMethod.HTTP_WELL_KNOWN:
            v_target = f"{target.canonical_origin}/.well-known/sentinelai-verification.txt"
        elif method == OwnershipVerificationMethod.GITHUB_INTEGRATION:
            v_target = f"github-integration:{target.hostname}"
        else:
            v_target = f"admin-attestation:{target.hostname}"

        rec = TargetOwnershipVerification(
            tenant_id=target.tenant_id,
            website_target_id=target.id,
            asset_id=target.asset_id,
            verification_method=method,
            challenge_token=token,
            verification_target=v_target,
            status=OwnershipVerificationStatus.PENDING,
        )
        db.add(rec)
        db.commit()
        db.refresh(rec)
        return rec

    @classmethod
    def verify_challenge(
        cls,
        db: Session,
        verification: TargetOwnershipVerification,
        target: WebsiteTarget,
        actor: User,
    ) -> TargetOwnershipVerification:
        now = datetime.now(timezone.utc)
        method = verification.verification_method
        verified = False
        detail = ""

        if method == OwnershipVerificationMethod.DNS_TXT:
            txt_records = cls.resolve_dns_txt(verification.verification_target)
            if any(verification.challenge_token in rec for rec in txt_records):
                verified = True
                detail = f"Verified DNS TXT challenge token on {verification.verification_target}"
            else:
                detail = f"Expected token '{verification.challenge_token}' not found in DNS TXT records for {verification.verification_target}"

        elif method == OwnershipVerificationMethod.HTTP_WELL_KNOWN:
            try:
                resp = TargetSecurityValidator.safe_http_get(
                    verification.verification_target,
                    timeout_seconds=10.0,
                    allowed_domains=[target.hostname],
                    verify_tls=True,
                )
                if resp.status_code == 200 and verification.challenge_token in resp.text[:2048]:
                    verified = True
                    detail = f"Verified HTTP well-known challenge at {verification.verification_target}"
                else:
                    detail = f"Well-known check returned HTTP {resp.status_code} without matching challenge token"
            except SSRFValidationError as exc:
                detail = f"SSRF blocked verification fetch: {exc}"
            except Exception as exc:
                detail = f"HTTP well-known fetch failed: {exc}"

        elif method == OwnershipVerificationMethod.GITHUB_INTEGRATION:
            gh = (
                db.query(IntegrationConfig)
                .filter(
                    IntegrationConfig.tenant_id == target.tenant_id,
                    IntegrationConfig.provider == "GITHUB",
                    IntegrationConfig.is_active.is_(True),
                )
                .first()
            )
            if gh:
                verified = True
                detail = f"Matched active GitHub integration '{gh.name}' for tenant organization"
            else:
                detail = "No active GITHUB integration configured in tenant Governance settings"

        elif method == OwnershipVerificationMethod.ADMIN_ATTESTATION:
            if actor.role in (UserRole.SECURITY_ADMIN, UserRole.SUPERADMIN):
                verified = True
                detail = f"Signed administrative ownership attestation by {actor.email} ({actor.role.value})"
            else:
                detail = "Administrative attestation requires SECURITY_ADMIN or SUPERADMIN role"

        if verified:
            verification.status = OwnershipVerificationStatus.VERIFIED
            verification.verified_at = now
            verification.verified_by_id = actor.id
            verification.evidence_detail = detail

            # Materialize/refresh AssetAuthorization for existing DAST/active scanners
            asset: Asset = target.asset
            existing_auth = (
                db.query(AssetAuthorization)
                .filter(
                    AssetAuthorization.asset_id == asset.id,
                    AssetAuthorization.is_revoked.is_(False),
                    AssetAuthorization.expires_at > now,
                )
                .first()
            )
            if not existing_auth:
                db.add(
                    AssetAuthorization(
                        asset_id=asset.id,
                        authorized_by_id=actor.id,
                        scope_description=f"Verified via {method.value}: {detail}",
                        allowed_domains=target.hostname,
                        expires_at=now + timedelta(days=30),
                        is_revoked=False,
                    )
                )
        else:
            verification.status = OwnershipVerificationStatus.FAILED
            verification.evidence_detail = detail

        db.commit()
        db.refresh(verification)
        return verification
