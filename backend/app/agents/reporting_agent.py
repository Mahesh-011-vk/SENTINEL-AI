import html
import io
from datetime import datetime, timezone
from typing import Dict, Any, List
from sqlalchemy.orm import Session
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors

from app.models.project import Project
from app.models.finding import Finding
from app.models.scan import ScanJob
from app.models.website_assessment import WebsiteAssessment
from app.models.universal_inspection import UniversalInspection


class ReportingAgent:
    """
    Agent 12 — Reporting and Compliance Agent
    Produces evidence-backed summaries, maps findings to CWE/OWASP controls,
    and generates downloadable JSON and PDF reports.
    """

    @classmethod
    def generate_json_report(cls, db: Session, project_id: str) -> Dict[str, Any]:
        project = db.query(Project).filter(Project.id == project_id).first()
        if not project:
            raise ValueError("Project not found")

        findings: List[Finding] = db.query(Finding).filter(Finding.project_id == project_id).all()
        scans: List[ScanJob] = db.query(ScanJob).filter(ScanJob.project_id == project_id).all()

        findings_data = []
        for f in findings:
            evidence_list = [
                {
                    "type": ev.evidence_type,
                    "file": ev.file_path,
                    "lines": f"{ev.start_line}-{ev.end_line}",
                    "snippet": ev.sanitized_snippet
                }
                for ev in f.evidence
            ]
            findings_data.append({
                "id": f.id,
                "title": f.title,
                "description": f.description,
                "category": f.category.value,
                "scanner_name": f.scanner_name,
                "scanner_rule_id": f.scanner_rule_id,
                "cwe_id": f.cwe_id,
                "original_severity": f.original_severity.value,
                "cvss_score": f.cvss_score,
                "internal_risk_level": f.internal_risk_level.value,
                "internal_risk_score": f.internal_risk_score,
                "risk_rationale": f.risk_rationale,
                "status": f.status.value,
                "first_seen_at": f.first_seen_at.isoformat(),
                "last_seen_at": f.last_seen_at.isoformat(),
                "evidence": evidence_list
            })

        return {
            "platform": "SentinelAI Security Intelligence Platform",
            "report_version": "1.0.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "project": {
                "id": project.id,
                "name": project.name,
                "tenant_id": project.tenant_id
            },
            "summary_metrics": {
                "total_findings": len(findings),
                "critical": sum(1 for f in findings if f.internal_risk_level.value == "CRITICAL"),
                "high": sum(1 for f in findings if f.internal_risk_level.value == "HIGH"),
                "medium": sum(1 for f in findings if f.internal_risk_level.value == "MEDIUM"),
                "low": sum(1 for f in findings if f.internal_risk_level.value == "LOW"),
                "info": sum(1 for f in findings if f.internal_risk_level.value == "INFO"),
                "total_scans": len(scans)
            },
            "findings": findings_data,
            "methodology_and_limitations": (
                "Assessments are conducted using bounded static, dependency, secret, and dynamic security analyzers. "
                "AI may interpret evidence, but deterministic scanners are authoritative. "
                "A clean assessment indicates no findings from executed rules; untested components are not certified secure."
            )
        }

    @classmethod
    def generate_pdf_report(cls, db: Session, project_id: str) -> bytes:
        data = cls.generate_json_report(db, project_id)
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle('TitleStyle', parent=styles['Heading1'], fontSize=20, leading=24, textColor=colors.HexColor('#0F172A'))
        h2_style = ParagraphStyle('H2Style', parent=styles['Heading2'], fontSize=14, leading=18, textColor=colors.HexColor('#1E293B'))
        body_style = ParagraphStyle('BodyStyle', parent=styles['Normal'], fontSize=9, leading=12, textColor=colors.HexColor('#334155'))
        code_style = ParagraphStyle('CodeStyle', parent=styles['Normal'], fontSize=8, leading=10, textColor=colors.HexColor('#0F172A'), fontName="Courier")

        elements = []

        # Title & Meta
        elements.append(Paragraph("SentinelAI Security Assessment Report", title_style))
        elements.append(Paragraph(f"Project: <b>{html.escape(str(data['project']['name']))}</b> | Generated: {html.escape(str(data['generated_at'][:19]))} UTC", body_style))
        elements.append(Spacer(1, 14))

        # Executive Summary Table
        metrics = data["summary_metrics"]
        summary_table_data = [
            ["Total Findings", "Critical", "High", "Medium", "Low", "Scans Completed"],
            [
                str(metrics["total_findings"]),
                str(metrics["critical"]),
                str(metrics["high"]),
                str(metrics["medium"]),
                str(metrics["low"]),
                str(metrics["total_scans"])
            ]
        ]
        t = Table(summary_table_data, colWidths=[90, 80, 80, 80, 80, 100])
        t.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1E293B')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 6),
            ('BACKGROUND', (0, 1), (-1, 1), colors.HexColor('#F8FAFC')),
            ('GRID', (0, 0), (-1, -1), 1, colors.HexColor('#E2E8F0')),
        ]))
        elements.append(t)
        elements.append(Spacer(1, 18))

        # Findings Detail
        elements.append(Paragraph("Detailed Security Findings", h2_style))
        elements.append(Spacer(1, 8))

        for f in data["findings"]:
            elements.append(Paragraph(f"<b>[{html.escape(str(f['internal_risk_level']))}] {html.escape(str(f['title']))}</b>", h2_style))
            meta_line = (
                f"Category: {html.escape(str(f['category']))} | "
                f"Scanner: {html.escape(str(f['scanner_name']))} ({html.escape(str(f['scanner_rule_id']))}) | "
                f"CWE: {html.escape(str(f['cwe_id'] or 'N/A'))} | Status: {html.escape(str(f['status']))}"
            )
            elements.append(Paragraph(meta_line, body_style))
            elements.append(Paragraph(f"<b>Description:</b> {html.escape(str(f['description']))}", body_style))
            elements.append(Paragraph(f"<b>Internal Risk Rationale:</b> {html.escape(str(f['risk_rationale'] or 'N/A'))}", body_style))
            
            if f.get("evidence"):
                ev = f["evidence"][0]
                elements.append(Paragraph(f"<b>Evidence ({html.escape(str(ev['type']))}):</b> {html.escape(str(ev['file'] or 'N/A'))}", body_style))
                clean_snippet = html.escape(str(ev["snippet"])[:300])
                elements.append(Paragraph(f"<pre>{clean_snippet}</pre>", code_style))

            elements.append(Spacer(1, 10))

        # Methodology & Limitations Disclaimer
        elements.append(Spacer(1, 14))
        elements.append(Paragraph("<b>Methodology & Limitations:</b>", body_style))
        elements.append(Paragraph(data["methodology_and_limitations"], body_style))

        doc.build(elements)
        buffer.seek(0)
        return buffer.getvalue()

    @classmethod
    def generate_website_json_report(cls, db: Session, assessment_id: str) -> Dict[str, Any]:
        assessment = db.query(WebsiteAssessment).filter(WebsiteAssessment.id == assessment_id).first()
        if not assessment:
            raise ValueError("Website assessment not found")

        target = assessment.website_target
        job = assessment.scan_job
        findings: List[Finding] = (
            db.query(Finding)
            .filter(Finding.project_id == assessment.project_id, Finding.asset_id == assessment.asset_id)
            .all()
        )
        findings_out = [
            {
                "id": f.id,
                "title": f.title,
                "category": f.category.value,
                "severity": f.original_severity.value,
                "internal_risk_level": f.internal_risk_level.value,
                "internal_risk_score": f.internal_risk_score,
                "cvss_score": f.cvss_score,
                "cwe_id": f.cwe_id,
                "affected_url": f.affected_url or target.url,
                "detection_method": f.detection_method,
                "validation_status": f.validation_status,
                "confidence": f.confidence,
                "scanner_name": f.scanner_name,
                "status": f.status.value,
                "remediation_guidance": f.remediation_guidance,
                "risk_rationale": f.risk_rationale,
                "evidence": [
                    {"type": ev.evidence_type, "file": ev.file_path, "snippet": ev.sanitized_snippet}
                    for ev in f.evidence
                ],
            }
            for f in findings
        ]
        return {
            "platform": "SentinelAI Universal Website Security Assessment Engine",
            "report_version": "2.0.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "A_assessment_summary": {
                "assessment_id": assessment.id,
                "target_url": target.url,
                "canonical_origin": target.canonical_origin,
                "assessment_type": assessment.assessment_type.value,
                "authorization_state": assessment.authorization_state,
                "scan_profile": assessment.scan_profile.value,
                "scan_status": job.status.value if job else "UNKNOWN",
                "started_at": assessment.started_at.isoformat() if assessment.started_at else None,
                "completed_at": assessment.completed_at.isoformat() if assessment.completed_at else None,
                "scanner_executions": [
                    {
                        "scanner_name": ex.scanner_name.value,
                        "version": ex.scanner_version,
                        "status": ex.status.value,
                        "duration_s": ex.execution_time_seconds,
                        "error_log": ex.error_log,
                    }
                    for ex in (job.executions if job else [])
                ],
            },
            "B_security_posture": assessment.posture_summary_json or {},
            "C_security_categories": assessment.category_matrix_json or [],
            "D_findings": findings_out,
            "E_coverage_and_limitations": assessment.coverage_json or {},
            "disclaimer": (
                "No automated security assessment can guarantee the absence of vulnerabilities. "
                "PASSIVE observations are labeled POTENTIAL unless independently validated under explicit authorization."
            ),
        }

    @classmethod
    def generate_website_pdf_report(cls, db: Session, assessment_id: str) -> bytes:
        data = cls.generate_website_json_report(db, assessment_id)
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle("WTitle", parent=styles["Heading1"], fontSize=18, leading=22, textColor=colors.HexColor("#0D6E48"))
        h2_style = ParagraphStyle("WH2", parent=styles["Heading2"], fontSize=13, leading=16, textColor=colors.HexColor("#1E252B"))
        body_style = ParagraphStyle("WBody", parent=styles["Normal"], fontSize=9, leading=12, textColor=colors.HexColor("#334155"))

        summary = data["A_assessment_summary"]
        posture = data["B_security_posture"]
        elements = [
            Paragraph("SentinelAI Website Security Assessment Report", title_style),
            Paragraph(
                f"Target: <b>{html.escape(str(summary['target_url']))}</b> | "
                f"Profile: {html.escape(str(summary['scan_profile']))} ({html.escape(str(summary['authorization_state']))})",
                body_style,
            ),
            Spacer(1, 10),
            Paragraph(
                f"Overall Risk Score: <b>{posture.get('overall_risk_score', 0.0)}</b> | "
                f"Critical: {posture.get('critical', 0)} | High: {posture.get('high', 0)} | "
                f"Medium: {posture.get('medium', 0)} | Low: {posture.get('low', 0)} | Info: {posture.get('info', 0)}",
                body_style,
            ),
            Spacer(1, 14),
            Paragraph("Security Category Coverage Matrix", h2_style),
        ]

        for cat in data["C_security_categories"][:16]:
            elements.append(
                Paragraph(
                    f"<b>{html.escape(str(cat['category']))}</b>: {html.escape(str(cat['status']))} "
                    f"({html.escape(str(cat.get('reason', '')))})",
                    body_style,
                )
            )
        elements.append(Spacer(1, 12))
        elements.append(Paragraph("Findings & Evidence", h2_style))
        for f in data["D_findings"][:40]:
            elements.append(
                Paragraph(
                    f"<b>[{html.escape(str(f['internal_risk_level']))} | {html.escape(str(f['validation_status']))}] "
                    f"{html.escape(str(f['title']))}</b>",
                    body_style,
                )
            )
            elements.append(
                Paragraph(
                    f"URL: {html.escape(str(f['affected_url']))} | Remediation: {html.escape(str(f.get('remediation_guidance') or 'Review finding evidence'))}",
                    body_style,
                )
            )
            elements.append(Spacer(1, 6))

        elements.append(Spacer(1, 10))
        elements.append(Paragraph(f"<b>Limitations:</b> {html.escape(str(data['disclaimer']))}", body_style))
        doc.build(elements)
        buffer.seek(0)
        return buffer.getvalue()

    @classmethod
    def generate_universal_json_report(cls, db: Session, inspection_id: str) -> Dict[str, Any]:
        insp = db.query(UniversalInspection).filter(UniversalInspection.id == inspection_id).first()
        if not insp:
            raise ValueError("Universal inspection not found")
        findings: List[Finding] = (
            db.query(Finding)
            .filter(Finding.project_id == insp.project_id, Finding.asset_id == insp.asset_id)
            .order_by(Finding.internal_risk_score.desc())
            .all()
        )
        return {
            "platform": "SentinelAI Universal Application Inspection Platform",
            "report_version": "2.0.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "application_overview": {
                "inspection_id": insp.id,
                "submitted_input": insp.submitted_input,
                "input_kind": insp.input_kind,
                "detected_type": insp.detected_type,
                "inspection_mode": insp.inspection_mode,
                "application_model": insp.application_model_json or {},
                "started_at": insp.started_at.isoformat() if insp.started_at else None,
                "completed_at": insp.completed_at.isoformat() if insp.completed_at else None,
            },
            "inspection_coverage": insp.coverage_json or {},
            "security_scores": insp.scores_json or {},
            "recommended_action_plan": insp.action_plan_json or {},
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.original_severity.value,
                    "risk_level": f.internal_risk_level.value,
                    "risk_score": f.internal_risk_score,
                    "cwe_id": f.cwe_id,
                    "affected_location": f.affected_url or (f.evidence[0].file_path if f.evidence else None),
                    "detection_method": f.detection_method,
                    "validation_status": f.validation_status,
                    "confidence": f.confidence,
                    "remediation_guidance": f.remediation_guidance,
                }
                for f in findings
            ],
        }

    @classmethod
    def generate_universal_pdf_report(cls, db: Session, inspection_id: str) -> bytes:
        data = cls.generate_universal_json_report(db, inspection_id)
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle("UTitle", parent=styles["Heading1"], fontSize=18, leading=22, textColor=colors.HexColor("#0D6E48"))
        h2_style = ParagraphStyle("UH2", parent=styles["Heading2"], fontSize=13, leading=16, textColor=colors.HexColor("#1E252B"))
        body_style = ParagraphStyle("UBody", parent=styles["Normal"], fontSize=9, leading=12, textColor=colors.HexColor("#334155"))

        ov = data["application_overview"]
        sc = data["security_scores"]
        elements = [
            Paragraph("SentinelAI Universal Security Inspection Report", title_style),
            Paragraph(
                f"Target: <b>{html.escape(str(ov['submitted_input']))}</b> | "
                f"Detected Type: {html.escape(str(ov['detected_type']))} | Mode: {html.escape(str(ov['inspection_mode']))}",
                body_style,
            ),
            Spacer(1, 10),
            Paragraph(
                f"Overall Posture Score: <b>{sc.get('overall_score', 0)}/100</b> ({html.escape(str(sc.get('posture_rating', '')))}) | "
                f"Coverage: {sc.get('coverage_percentage', 0)}% ({html.escape(str(sc.get('confidence_level', 'LOW')))} confidence)",
                body_style,
            ),
            Spacer(1, 12),
            Paragraph("Prioritized Remediation Actions", h2_style),
        ]
        for rec in (data["recommended_action_plan"].get("all_recommendations") or [])[:30]:
            elements.append(
                Paragraph(
                    f"<b>[{html.escape(str(rec['priority']))} · {html.escape(str(rec['smart_action_label']))}] "
                    f"{html.escape(str(rec['title']))}</b>",
                    body_style,
                )
            )
            elements.append(
                Paragraph(
                    f"Where: {html.escape(str(rec['where_is_problem']))} | Fix: {html.escape(str(rec['how_to_fix']))}",
                    body_style,
                )
            )
            elements.append(Spacer(1, 6))
        doc.build(elements)
        buffer.seek(0)
        return buffer.getvalue()


reporting_agent = ReportingAgent()
