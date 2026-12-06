from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
import zipfile

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.engines.cloud_security import CloudInfraSecurityAdapter
from app.engines.database_security import DatabaseSecurityAdapter
from app.engines.mobile_security import MobileSecurityAdapter
from app.models.asset import Asset, AssetType
from app.models.finding import Finding, FindingCategory, FindingSeverity, FindingStatus, RiskLevel
from app.models.project import Project
from app.models.scan import AssessmentMode, ScanJob, ScanStatus, ScanType, ScannerExecutionStatus
from app.models.user import User, UserRole
from app.worker.k8s_runner import K8sJobRunner


def test_mobile_security_engine_android_ios_and_apk(tmp_path):
    manifest = tmp_path / "AndroidManifest.xml"
    manifest.write_text(
        """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.sentinel.mobile">
  <application android:debuggable="true" android:allowBackup="true" android:usesCleartextTraffic="true">
    <activity android:name=".DeepLinkActivity" android:exported="true" />
  </application>
</manifest>
""",
        encoding="utf-8",
    )

    plist_path = tmp_path / "Info.plist"
    plist_path.write_text(
        """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>NSAppTransportSecurity</key>
  <dict><key>NSAllowsArbitraryLoads</key><true/></dict>
</dict>
</plist>
""",
        encoding="utf-8",
    )

    kt_file = tmp_path / "Storage.kt"
    kt_file.write_text('val prefs = context.getSharedPreferences("auth", Context.MODE_WORLD_READABLE)\n', encoding="utf-8")

    # Package an APK zip as well
    apk_path = tmp_path / "app-release.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.write(manifest, arcname="AndroidManifest.xml")

    adapter = MobileSecurityAdapter()
    res = adapter.scan(str(tmp_path), "SOURCE_CODE")
    assert res.status == ScannerExecutionStatus.SUCCESS
    rule_ids = {f.scanner_rule_id for f in res.findings}
    assert "mobile.android.debuggable-enabled" in rule_ids
    assert "mobile.android.allow-backup" in rule_ids
    assert "mobile.android.cleartext-traffic" in rule_ids
    assert "mobile.android.exported-component" in rule_ids
    assert "mobile.android.world-readable-storage" in rule_ids
    assert "mobile.ios.ats-arbitrary-loads" in rule_ids


def test_cloud_infra_security_engine(tmp_path):
    iam_file = tmp_path / "iam-admin-policy.json"
    iam_file.write_text(
        json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "*",
                        "Resource": "*",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    compose_file = tmp_path / "docker-compose.yml"
    compose_file.write_text(
        """services:
  runner:
    image: alpine:latest
    privileged: true
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
""",
        encoding="utf-8",
    )

    adapter = CloudInfraSecurityAdapter()
    res = adapter.scan(str(tmp_path), "SOURCE_CODE")
    assert res.status == ScannerExecutionStatus.SUCCESS
    rule_ids = {f.scanner_rule_id for f in res.findings}
    assert "cloud.iam.wildcard-admin" in rule_ids
    assert "cloud.iam.public-principal" in rule_ids
    assert "cloud.container.privileged-service" in rule_ids
    assert "cloud.container.docker-socket-mount" in rule_ids


def test_database_security_engine(tmp_path):
    db_cfg = tmp_path / ".env.database"
    db_cfg.write_text("DATABASE_URL=postgresql://app:pass@127.0.0.1:5432/prod?sslmode=disable\n", encoding="utf-8")

    pg_hba = tmp_path / "pg_hba.conf"
    pg_hba.write_text("host all all 0.0.0.0/0 trust\n", encoding="utf-8")

    redis_conf = tmp_path / "redis.conf"
    redis_conf.write_text("protected-mode no\nbind 0.0.0.0:6379\n", encoding="utf-8")

    compose = tmp_path / "docker-compose.db.yml"
    compose.write_text("services:\n  db:\n    ports:\n      - '0.0.0.0:5432:5432'\n", encoding="utf-8")

    adapter = DatabaseSecurityAdapter()
    res = adapter.scan(str(tmp_path), "SOURCE_CODE")
    assert res.status == ScannerExecutionStatus.SUCCESS
    rule_ids = {f.scanner_rule_id for f in res.findings}
    assert "db.transport.ssl-disabled" in rule_ids
    assert "db.postgres.trust-auth" in rule_ids
    assert "db.redis.protected-mode-off" in rule_ids
    assert "db.network.public-port-binding" in rule_ids


def test_k8s_job_runner_and_metrics_endpoint(client: TestClient):
    manifest = K8sJobRunner.build_scanner_job_manifest(
        scan_job_id="12345678-1234-1234-1234-1234567890ab",
        tenant_id="tenant-alpha",
    )
    assert manifest["kind"] == "Job"
    pod_spec = manifest["spec"]["template"]["spec"]
    assert pod_spec["automountServiceAccountToken"] is False
    assert pod_spec["securityContext"]["runAsNonRoot"] is True
    container = pod_spec["containers"][0]
    assert container["securityContext"]["allowPrivilegeEscalation"] is False
    assert container["securityContext"]["readOnlyRootFilesystem"] is True
    assert container["securityContext"]["capabilities"]["drop"] == ["ALL"]

    res = client.get("/metrics")
    assert res.status_code == 200
    assert "sentinelai_http_requests_total" in res.text
    assert "X-Request-ID" in res.headers


def test_governance_org_policies_schedules_posture_notifications_and_hmac_webhook(
    client: TestClient,
    db: Session,
    tenant_alpha,
    engineer_user: User,
    engineer_token: str,
    secadmin_user: User,
    secadmin_token: str,
    tmp_path,
):
    repo_dir = tmp_path / "mobile-banking-app"
    os.makedirs(repo_dir, exist_ok=True)
    (repo_dir / "AndroidManifest.xml").write_text(
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application android:debuggable="true"/></manifest>',
        encoding="utf-8",
    )

    project = Project(tenant_id=tenant_alpha.id, name="Mobile Banking", description="Enterprise mobile platform")
    db.add(project)
    db.commit()
    db.refresh(project)

    asset = Asset(
        project_id=project.id,
        name="Mobile Repo",
        asset_type=AssetType.MOBILE_APP,
        target_locator=str(repo_dir),
    )
    db.add(asset)
    db.commit()
    db.refresh(asset)

    seed_job = ScanJob(
        project_id=project.id,
        asset_id=asset.id,
        triggered_by_id=secadmin_user.id,
        scan_type=ScanType.SAST,
        assessment_mode=AssessmentMode.WHITE_BOX,
        status=ScanStatus.COMPLETED,
    )
    db.add(seed_job)
    db.commit()
    db.refresh(seed_job)

    now = datetime.now(timezone.utc)
    db.add(
        Finding(
            project_id=project.id,
            asset_id=asset.id,
            scan_job_id=seed_job.id,
            title="Critical Unencrypted Token",
            description="Sensitive token exposed",
            category=FindingCategory.SECRET,
            scanner_name="SECRET",
            scanner_rule_id="secret.token.exposed",
            original_severity=FindingSeverity.CRITICAL,
            cvss_score=9.2,
            internal_risk_score=95.0,
            internal_risk_level=RiskLevel.CRITICAL,
            status=FindingStatus.OPEN,
            fingerprint="fp-crit-1",
            first_seen_at=now,
            last_seen_at=now,
        )
    )
    db.commit()

    admin_hdrs = {"Authorization": f"Bearer {secadmin_token}"}
    eng_hdrs = {"Authorization": f"Bearer {engineer_token}"}

    # 1. Organization info & role management
    org_res = client.get("/api/v1/orgs/current", headers=eng_hdrs)
    assert org_res.status_code == 200
    assert org_res.json()["slug"] == "alpha-corp"

    users_res = client.get("/api/v1/orgs/users", headers=admin_hdrs)
    assert users_res.status_code == 200
    assert len(users_res.json()) >= 2

    # Engineer cannot list/modify org users
    assert client.get("/api/v1/orgs/users", headers=eng_hdrs).status_code == 403

    role_res = client.patch(
        f"/api/v1/orgs/users/{engineer_user.id}/role",
        json={"role": UserRole.AUDITOR.value},
        headers=admin_hdrs,
    )
    assert role_res.status_code == 200
    assert role_res.json()["role"] == "AUDITOR"

    # Restore role to ENGINEER for schedule creation test
    client.patch(
        f"/api/v1/orgs/users/{engineer_user.id}/role",
        json={"role": UserRole.ENGINEER.value},
        headers=admin_hdrs,
    )

    # 2. Policy Definition CRUD
    pol_res = client.post(
        f"/api/v1/projects/{project.id}/policies",
        json={"name": "Strict Fintech Gate", "max_critical_findings": 0, "allow_unresolved_secrets": False},
        headers=admin_hdrs,
    )
    assert pol_res.status_code == 201
    assert pol_res.json()["name"] == "Strict Fintech Gate"
    assert len(client.get(f"/api/v1/projects/{project.id}/policies", headers=eng_hdrs).json()) == 1

    # 3. Continuous Monitoring Schedule + Posture Snapshot + Notification Event
    sched_res = client.post(
        f"/api/v1/projects/{project.id}/schedules",
        json={"asset_id": asset.id, "scan_type": "FULL", "assessment_mode": "CONTINUOUS", "cron_expression": "0 3 * * *"},
        headers=eng_hdrs,
    )
    assert sched_res.status_code == 201
    assert sched_res.json()["cron_expression"] == "0 3 * * *"

    snap_res = client.post(f"/api/v1/projects/{project.id}/posture/snapshot", headers=eng_hdrs)
    assert snap_res.status_code == 201
    snap_body = snap_res.json()
    assert snap_body["critical_count"] == 1
    assert snap_body["policy_status"] == "FAILED"

    hist_res = client.get(f"/api/v1/projects/{project.id}/posture/history", headers=eng_hdrs)
    assert hist_res.status_code == 200
    assert len(hist_res.json()) == 1

    notifs = client.get("/api/v1/notifications", headers=eng_hdrs).json()
    assert len(notifs) >= 1
    assert notifs[0]["is_read"] is False
    read_res = client.patch(f"/api/v1/notifications/{notifs[0]['id']}/read", headers=eng_hdrs)
    assert read_res.status_code == 200
    assert read_res.json()["is_read"] is True

    # 4. CI/CD Integration + HMAC-SHA256 Webhook verification
    webhook_secret = "super-ci-webhook-secret-123"
    integ_res = client.post(
        "/api/v1/integrations",
        json={"provider": "GITHUB", "name": "GitHub Actions CI", "webhook_secret": webhook_secret},
        headers=admin_hdrs,
    )
    assert integ_res.status_code == 201
    integ_id = integ_res.json()["id"]
    assert integ_res.json()["has_webhook_secret"] is True

    payload_bytes = json.dumps({"repository": {"html_url": str(repo_dir)}}).encode("utf-8")

    # Missing/invalid signature rejected with 401
    bad_sig = client.post(
        f"/api/v1/webhooks/ci/{integ_id}",
        content=payload_bytes,
        headers={"Content-Type": "application/json", "X-Hub-Signature-256": "sha256=deadbeef"},
    )
    assert bad_sig.status_code == 401

    valid_sig = "sha256=" + hmac.new(webhook_secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    good_res = client.post(
        f"/api/v1/webhooks/ci/{integ_id}",
        content=payload_bytes,
        headers={"Content-Type": "application/json", "X-Hub-Signature-256": valid_sig},
    )
    assert good_res.status_code == 202
    assert len(good_res.json()["triggered_scans"]) == 1
