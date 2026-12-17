"""Dashboard aggregate endpoint - the home page data in a single call."""

from __future__ import annotations

from fastapi import APIRouter, Query, Request

from ..database import db_stats
from ..host.resource_collector import ResourceCollector
from ..storage.alert_repository import AlertRepository
from ..storage.event_repository import EventRepository
from ..utils import iso_from_ts, now_ts
from .routes_health import live_snapshot

router = APIRouter()
TAG = "dashboard"

_events = EventRepository()
_alerts = AlertRepository()
_resources = ResourceCollector()


@router.get("/dashboard/overview")
def overview(request: Request, minutes: int = Query(15, ge=1, le=240)) -> dict:
    settings = request.app.state.settings
    state = getattr(request.app.state, "netsentry", None)

    payload = {
        "generated_at": iso_from_ts(now_ts()),
        "mode": settings.mode,
        "flow_stats": _events.flow_stats(minutes=minutes),
        "alert_summary": _alerts.summary(),
        "alerts_timeline": _alerts.timeline(minutes=minutes, buckets=min(minutes, 30)),
        "flows_timeseries": _events.flows_timeseries(minutes=minutes, buckets=min(minutes, 30)),
        "top_rules": _alerts.top_rules(),
        "top_talkers": _events.top_talkers(minutes=minutes),
        "system": _resources.snapshot(),
        "database": db_stats(),
    }
    if state is not None:
        payload["capture"] = state.health.snapshot()
        payload["queue"] = state.queue.stats()
        payload["features"] = state.features.stats()
        payload["detection"] = state.detection.status()
    else:
        # API-only process: show live capture counters from the runtime's last
        # health snapshot instead of empty values.
        live = live_snapshot()
        if live:
            payload["capture"] = live["capture"]
            payload["queue"] = live["queue"]
    return payload
