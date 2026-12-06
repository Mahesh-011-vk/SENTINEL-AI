from datetime import datetime, timezone
from celery.exceptions import MaxRetriesExceededError
from app.worker.celery_app import celery_app
from app.database import SessionLocal
from app.models.scan import ScanJob, ScanStatus
from app.scanners.manager import scanner_manager


@celery_app.task(bind=True, name="tasks.execute_scan_job", max_retries=2)
def execute_scan_job_task(self, scan_job_id: str):
    """
    Celery background worker task for running a dispatched security scan job.
    Transitions exhausted retries to FAILED status and logs to DLQ.
    """
    db = SessionLocal()
    try:
        job = scanner_manager.execute_scan_job(db, scan_job_id)
        return {
            "job_id": job.id,
            "status": job.status.value,
            "scanners_executed": len(job.executions),
            "findings_count": len(job.findings),
        }
    except Exception as exc:
        db.rollback()
        try:
            raise self.retry(exc=exc, countdown=10 * (self.request.retries + 1))
        except MaxRetriesExceededError:
            job = db.query(ScanJob).filter(ScanJob.id == scan_job_id).first()
            if job and job.status not in (ScanStatus.COMPLETED, ScanStatus.CANCELLED):
                job.status = ScanStatus.FAILED
                job.error_message = f"Worker execution failed after retries: {str(exc)}"
                job.completed_at = datetime.now(timezone.utc)
                db.commit()
            dead_letter_scan_job_task.delay(scan_job_id, str(exc))
            raise
    finally:
        db.close()


@celery_app.task(name="tasks.dead_letter_scan_job")
def dead_letter_scan_job_task(scan_job_id: str, reason: str):
    """Dead-letter sink for permanently failed scan jobs."""
    return {"scan_job_id": scan_job_id, "status": "DEAD_LETTERED", "reason": reason}
