"""Celery (Redis broker) wiring: separate queues per workload, idempotent acks-late tasks, retries for transient infrastructure problems, liveness heartbeats
and recovery of interrupted scans. `queue_mode=inline` runs the same task function in a thread of the API process (tests/dev only)."""

from __future__ import annotations

import logging
import threading
import time
from typing import Any

from celery import Celery

from app.config.settings import Settings, get_settings

log = logging.getLogger("autofix.queue")
QUEUES = ("web", "security", "performance", "repair")
HEARTBEAT_TTL = 90

_inline_hb: dict[str, float] = {}


def make_celery(settings: Settings) -> Celery:
    app = Celery("autofix", broker=settings.redis_url, backend=None, include=["app.product.queueing"])
    app.conf.update(
        task_default_queue="web",
        task_acks_late=True,
        task_reject_on_worker_lost=True,
        worker_prefetch_multiplier=1,
        task_track_started=False,
        broker_connection_retry_on_startup=True,
        broker_transport_options={"visibility_timeout": 3600},
        task_serializer="json",
        accept_content=["json"],
        task_ignore_result=True,
        timezone="UTC",
    )
    return app


celery_app = make_celery(get_settings())


def _redis(settings: Settings):  # noqa: ANN202
    import redis

    return redis.Redis.from_url(settings.redis_url, socket_connect_timeout=2, socket_timeout=2)


def redis_online(settings: Settings) -> bool:
    try:
        return bool(_redis(settings).ping())
    except Exception:  # noqa: BLE001
        return False


def heartbeat(settings: Settings, scan_id: str) -> None:
    if settings.queue_mode == "inline":
        _inline_hb[scan_id] = time.monotonic()
        return
    try:
        _redis(settings).setex(f"autofix:hb:{scan_id}", HEARTBEAT_TTL, "1")
    except Exception:  # noqa: BLE001, S110
        pass


def alive(settings: Settings, scan_id: str) -> bool:
    if settings.queue_mode == "inline":
        return time.monotonic() - _inline_hb.get(scan_id, 0.0) < HEARTBEAT_TTL
    try:
        return bool(_redis(settings).exists(f"autofix:hb:{scan_id}"))
    except Exception:  # noqa: BLE001
        return True  # cannot tell: do not kill a possibly healthy scan


def queue_status(settings: Settings) -> dict[str, Any]:
    if settings.queue_mode == "inline":
        return {
            "backend": "inline",
            "online": True,
            "note": "scans run in threads of the API process (development mode)",
        }
    return {"backend": "celery+redis", "online": redis_online(settings), "queues": list(QUEUES)}


def enqueue(settings: Settings, scan_id: str, queue: str) -> None:
    if settings.queue_mode == "inline":
        from app.product.executor import run_web_scan

        threading.Thread(
            target=run_web_scan, args=(settings, scan_id), daemon=True, name=f"scan-{scan_id[:8]}"
        ).start()
        return
    run_scan_task.apply_async(args=[scan_id], queue=queue)


@celery_app.task(name="autofix.run_scan", bind=True, max_retries=3)
def run_scan_task(self, scan_id: str) -> str:  # noqa: ANN001
    from app.product.executor import default_service, run_web_scan

    settings = get_settings()
    res = run_web_scan(settings, scan_id)
    if res == "busy":
        try:
            raise self.retry(countdown=20)
        except self.MaxRetriesExceededError:
            svc = default_service(settings)
            svc.finish(
                scan_id,
                "failed",
                "other workloads kept the measurement gate busy; retries exhausted (re-run the scan)",
                {"agents": [], "current_step": None},
                None,
            )
            return "failed"
    return res


def enqueue_repair(settings: Settings, repair_id: str, opts: dict[str, Any] | None = None) -> None:
    if settings.queue_mode == "inline":
        from app.product.repairs import run_repair

        threading.Thread(
            target=run_repair, args=(settings, repair_id, opts), daemon=True, name=f"repair-{repair_id[:8]}"
        ).start()
        return
    run_repair_task.apply_async(args=[repair_id, opts or {}], queue="repair")


@celery_app.task(name="autofix.run_repair", bind=True, max_retries=5)
def run_repair_task(self, repair_id: str, opts: dict[str, Any] | None = None) -> str:  # noqa: ANN001
    from app.product.repairs import run_repair

    res = run_repair(get_settings(), repair_id, opts)
    if res == "busy":
        raise self.retry(countdown=20)
    return res


@celery_app.task(name="autofix.maintenance")
def maintenance() -> dict[str, int]:
    from app.product.maintenance import (
        expire_repair_workspaces,
        purge_expired,
        recover_interrupted,
        recover_interrupted_repairs,
    )

    s = get_settings()
    return {
        "recovered": recover_interrupted(s),
        "recovered_repairs": recover_interrupted_repairs(s),
        "purged": purge_expired(s),
        "expired_workspaces": expire_repair_workspaces(s),
    }
