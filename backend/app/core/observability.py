import json
import logging
import time
import uuid
from collections import defaultdict
from threading import Lock
from typing import Dict
from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

logger = logging.getLogger("sentinelai.access")


class MetricsRegistry:
    """Thread-safe in-memory Prometheus text-format metrics registry."""

    def __init__(self):
        self._lock = Lock()
        self.http_requests: Dict[str, int] = defaultdict(int)
        self.http_duration_sum: float = 0.0
        self.http_duration_count: int = 0

    def observe_request(self, method: str, path: str, status_code: int, duration_seconds: float) -> None:
        key = f'{method}|{path}|{status_code}'
        with self._lock:
            self.http_requests[key] += 1
            self.http_duration_sum += duration_seconds
            self.http_duration_count += 1

    def render_prometheus(self) -> str:
        lines = [
            "# HELP sentinelai_http_requests_total Total HTTP requests handled by FastAPI gateway",
            "# TYPE sentinelai_http_requests_total counter",
        ]
        with self._lock:
            for key, val in sorted(self.http_requests.items()):
                method, path, status = key.split("|", 2)
                lines.append(
                    f'sentinelai_http_requests_total{{method="{method}",path="{path}",status="{status}"}} {val}'
                )
            lines.extend([
                "# HELP sentinelai_http_request_duration_seconds_sum Total HTTP latency in seconds",
                "# TYPE sentinelai_http_request_duration_seconds_sum counter",
                f"sentinelai_http_request_duration_seconds_sum {self.http_duration_sum:.6f}",
                "# HELP sentinelai_http_request_duration_seconds_count Count of observed HTTP requests",
                "# TYPE sentinelai_http_request_duration_seconds_count counter",
                f"sentinelai_http_request_duration_seconds_count {self.http_duration_count}",
            ])
        return "\n".join(lines) + "\n"


metrics_registry = MetricsRegistry()


class ObservabilityMiddleware(BaseHTTPMiddleware):
    """Adds X-Request-ID correlation, structured JSON logging, and Prometheus metrics."""

    async def dispatch(self, request: Request, call_next):
        request_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        start = time.perf_counter()
        response: Response = await call_next(request)
        duration = time.perf_counter() - start

        response.headers["X-Request-ID"] = request_id
        metrics_registry.observe_request(request.method, request.url.path, response.status_code, duration)
        logger.info(
            json.dumps({
                "request_id": request_id,
                "method": request.method,
                "path": request.url.path,
                "status": response.status_code,
                "duration_ms": round(duration * 1000, 2),
            })
        )
        return response
