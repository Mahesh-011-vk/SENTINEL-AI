# SENTINEL AI — Bounded Remediation & Sandbox Verification Workflow

## 1. End-to-End Lifecycle
1. **Normalized Finding Ingestion (`OPEN`)**: Deterministic scanner records `Finding` + redacted `FindingEvidence`.
2. **Bounded Remediation Proposal (`REMEDIATION_IN_PROGRESS` / `PROPOSED`)**:
   - Engineers (or AI advisory) draft a unified diff patch and attach it to a `RemediationRecord` (`POST /api/v1/findings/{finding_id}/remediations`).
   - Tenant isolation is enforced on both the finding and assignee (`403 Forbidden` across tenants).
3. **Human Security Admin Gate (`APPROVED` / `REJECTED`)**:
   - Only `SECURITY_ADMIN` or `SUPERADMIN` roles may approve or reject proposed patches (`PATCH /api/v1/remediations/{remediation_id}/review`).
4. **Isolated Sandbox Apply & Re-Verify (`POST /api/v1/remediations/{remediation_id}/apply-and-verify`)**:
   - `PatchVerificationSandbox.apply_and_verify` (`backend/app/agents/patch_sandbox.py`) refuses any unapproved patch (`ValueError` -> `HTTP 400`).
   - Copies the authorized workspace into an ephemeral `tempfile.mkdtemp` directory.
   - Applies the unified diff safely (`git apply` with pure-Python unified-diff fallback constrained to prevent `../` path traversal).
   - Executes targeted regression unit tests (`pytest` when present) and re-runs the originating scanner (`scanner_manager`).
5. **Deterministic Verification (`POST /api/v1/findings/{finding_id}/verify`)**:
   - `VerificationAgent` requires the originating scanner (for the finding's `category`/`scanner_name`) to execute with `ScannerExecutionStatus.SUCCESS` on the same `(project_id, asset_id)`.
   - If the originating scanner was `SKIPPED`, `FAILED`, or `TIMEOUT`, the outcome is strictly `INCONCLUSIVE`—never falsely marked `VERIFIED_RESOLVED`.
   - When `SUCCESS` and the finding fingerprint disappears, status transitions to `VERIFIED_RESOLVED`; if still detected, `REOPENED` or `STILL_DETECTED`.
