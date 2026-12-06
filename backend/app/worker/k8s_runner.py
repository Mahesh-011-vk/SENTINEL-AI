from typing import Any, Dict


class K8sJobRunner:
    """
    Generates hardened Kubernetes batch/v1 Job specifications for running
    untrusted scan workloads in isolated ephemeral pods with dropped capabilities,
    non-root execution, read-only root filesystem, and resource quotas.
    """

    @staticmethod
    def build_scanner_job_manifest(
        scan_job_id: str,
        tenant_id: str,
        worker_image: str = "sentinelai-worker:latest",
        namespace: str = "sentinelai-workers",
        timeout_seconds: int = 300,
    ) -> Dict[str, Any]:
        safe_name = f"sentinel-scan-{scan_job_id[:12].lower()}"
        return {
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": safe_name,
                "namespace": namespace,
                "labels": {
                    "app.kubernetes.io/name": "sentinelai-scanner",
                    "sentinelai.io/scan-job-id": scan_job_id,
                    "sentinelai.io/tenant-id": tenant_id,
                },
            },
            "spec": {
                "backoffLimit": 1,
                "activeDeadlineSeconds": timeout_seconds,
                "ttlSecondsAfterFinished": 600,
                "template": {
                    "metadata": {
                        "labels": {
                            "app.kubernetes.io/name": "sentinelai-scanner",
                            "sentinelai.io/tenant-id": tenant_id,
                        }
                    },
                    "spec": {
                        "restartPolicy": "Never",
                        "automountServiceAccountToken": False,
                        "securityContext": {
                            "runAsNonRoot": True,
                            "runAsUser": 1000,
                            "runAsGroup": 1000,
                            "seccompProfile": {"type": "RuntimeDefault"},
                        },
                        "containers": [
                            {
                                "name": "scanner",
                                "image": worker_image,
                                "command": [
                                    "python",
                                    "-m",
                                    "app.worker.run_single_job",
                                    "--scan-job-id",
                                    scan_job_id,
                                ],
                                "securityContext": {
                                    "allowPrivilegeEscalation": False,
                                    "readOnlyRootFilesystem": True,
                                    "capabilities": {"drop": ["ALL"]},
                                },
                                "resources": {
                                    "requests": {"cpu": "250m", "memory": "512Mi"},
                                    "limits": {"cpu": "1000m", "memory": "2Gi"},
                                },
                                "volumeMounts": [
                                    {"name": "scratch", "mountPath": "/tmp"}
                                ],
                            }
                        ],
                        "volumes": [
                            {"name": "scratch", "emptyDir": {"sizeLimit": "512Mi"}}
                        ],
                    },
                },
            },
        }
