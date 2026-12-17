"""Health and system endpoints."""

from __future__ import annotations

import time
from typing import Any

from fastapi import APIRouter, Request

from ..database import db_stats
from ..host.resource_collector import ResourceCollector
from ..storage.event_repository import EventRepository
from ..utils import now_ts

router = APIRouter()
TAG = "health"

_resources = ResourceCollector()
_live_events = EventRepository()


def _runtime_state(request: Request) -> Any:
    return getattr(request.app.state, "netsentry", None)


def live_snapshot(within_seconds: float = 30.0) -> dict | None:
    """Latest capture health written by the runtime process (WAL-shared DB).

    When the API runs in its own process (`run_netsentry.py api`), the capture
    runtime is not in memory here. The runtime stores a health snapshot every few
    seconds, so the dashboard can still show live packets/queue counters.
    Returns {"capture": ..., "queue": ...} or None when no fresh snapshot exists.
    """
    try:
        rows = _live_events.recent_health(limit=1)
    except Exception:
        return None
    if not rows:
        return None
    row = rows[0]
    ts = float(row.get("ts") or 0.0)
    if ts <= 0.0 or now_ts() - ts > within_seconds:
        return None
    capture = {
        "mode": row.get("mode", ""),
        "interface": row.get("interface", ""),
        "packets_seen": row.get("packets_seen", 0),
        "flows_seen": row.get("flows_seen", 0),
        "alerts_raised": row.get("alerts_raised", 0),
        "queue_dropped": row.get("queue_dropped", 0),
        "capture_errors": row.get("capture_errors", 0),
        "packets_per_second": row.get("packets_per_second", 0.0),
        "last_error": None,
    }
    queue = {
        "depth": row.get("queue_depth", 0),
        "dropped": row.get("queue_dropped", 0),
    }
    return {"capture": capture, "queue": queue}


@router.get("/health")
def health(request: Request) -> dict:
    settings = request.app.state.settings
    state = _runtime_state(request)
    payload: dict[str, Any] = {
        "status": "ok",
        "name": settings.name,
        "version": settings.version,
        "mode": settings.mode,
        "environment": settings.environment,
        "uptime_seconds": round(time.time() - request.app.state.started_at, 1),
        "database": db_stats(),
    }
    if state is not None:
        payload["capture"] = state.health.snapshot()
        payload["queue"] = state.queue.stats()
        payload["features"] = state.features.stats()
        payload["detection"] = state.detection.status()
        payload["rule_engine"] = state.rules.stats()
        payload["socket_correlation"] = {
            "table_size": state.sockets.table.size,
            "version": state.sockets.table.version,
            "last_error": state.sockets.last_error,
        }
    else:
        payload["status"] = "api-only"
        payload["note"] = "The capture runtime is not running in this process (API mode only)."
        live = live_snapshot()
        if live:
            payload["capture"] = live["capture"]
            payload["queue"] = live["queue"]
    return payload


@router.get("/system")
def system() -> dict:
    return _resources.snapshot()
