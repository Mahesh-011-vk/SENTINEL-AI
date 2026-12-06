import os
from celery import Celery
from kombu import Queue

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")

celery_app = Celery(
    "sentinelai_worker",
    broker=REDIS_URL,
    backend=REDIS_URL,
    include=["app.worker.tasks"]
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,
    task_time_limit=360,
    task_soft_time_limit=330,
    worker_concurrency=2,
    task_default_queue="scans",
    task_queues=(
        Queue("scans"),
        Queue("dast"),
        Queue("dlq"),
    ),
    task_routes={
        "tasks.execute_scan_job": {"queue": "scans"},
        "tasks.dead_letter_scan_job": {"queue": "dlq"},
    },
)
