"""HTTP client used by the Streamlit dashboard."""

from __future__ import annotations

import os
import time
from typing import Any

import httpx

DEFAULT_BASE = os.getenv("NETSENTRY_API_BASE_URL", "http://127.0.0.1:8000")
# The runtime writes to SQLite in batches, so a large query can take 1-3s.
# 15s plus one retry avoids a false "API unreachable" message under load.
TIMEOUT = 15.0
RETRIES = 1


def api_base() -> str:
    return os.getenv("NETSENTRY_API_BASE_URL", DEFAULT_BASE).rstrip("/")


def _headers() -> dict[str, str]:
    """Send the bearer header when API token auth is on (NETSENTRY_API_TOKEN)."""
    token = (os.getenv("NETSENTRY_API_TOKEN", "") or "").strip()
    return {"Authorization": f"Bearer {token}"} if token else {}


def get(path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    url = f"{api_base()}{path}"
    last_detail = ""
    for attempt in range(RETRIES + 1):
        try:
            response = httpx.get(url, params=params, timeout=TIMEOUT, headers=_headers())
            response.raise_for_status()
            data = response.json()
            return data if isinstance(data, dict) else {"data": data}
        except httpx.HTTPStatusError as exc:
            return {"error": f"HTTP {exc.response.status_code}", "detail": exc.response.text[:300]}
        except httpx.HTTPError as exc:
            last_detail = str(exc)
            if attempt < RETRIES:
                time.sleep(0.5)
                continue
        except ValueError:
            return {"error": "invalid_json"}
    return {"error": "api_unreachable", "detail": last_detail}


def post(path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    url = f"{api_base()}{path}"
    last_exc: Exception | None = None
    for attempt in range(RETRIES + 1):
        try:
            response = httpx.post(url, params=params, timeout=TIMEOUT, headers=_headers())
            response.raise_for_status()
            return response.json()
        except httpx.HTTPError as exc:  # pragma: no cover - dashboard side
            last_exc = exc
            if attempt < RETRIES:
                time.sleep(0.5)
                continue
        except Exception as exc:  # pragma: no cover - dashboard side
            return {"error": str(exc)}
    return {"error": str(last_exc)}


def post_json(path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
    url = f"{api_base()}{path}"
    last_detail = ""
    for attempt in range(RETRIES + 1):
        try:
            response = httpx.post(url, json=payload or {}, timeout=TIMEOUT, headers=_headers())
            response.raise_for_status()
            data = response.json()
            return data if isinstance(data, dict) else {"data": data}
        except httpx.HTTPStatusError as exc:
            detail = exc.response.text[:300]
            try:
                detail = exc.response.json().get("detail", detail)
            except ValueError:
                pass
            return {"error": f"HTTP {exc.response.status_code}", "detail": detail}
        except httpx.HTTPError as exc:
            last_detail = str(exc)
            if attempt < RETRIES:
                time.sleep(0.5)
                continue
    return {"error": "api_unreachable", "detail": last_detail}


def is_online() -> bool:
    result = get("/api/health")
    return "error" not in result


# ---- convenience wrappers ------------------------------------------------- #
def overview(minutes: int = 15) -> dict:
    return get("/api/dashboard/overview", {"minutes": minutes})


def health() -> dict:
    return get("/api/health")


def flows(limit: int = 200, src_ip: str | None = None, app_protocol: str | None = None) -> dict:
    params: dict[str, Any] = {"limit": limit}
    if src_ip:
        params["src_ip"] = src_ip
    if app_protocol:
        params["app_protocol"] = app_protocol
    return get("/api/events/flows", params)


def alerts(limit: int = 100, severity: str | None = None, status: str | None = None) -> dict:
    params: dict[str, Any] = {"limit": limit}
    if severity:
        params["severity"] = severity
    if status:
        params["status"] = status
    return get("/api/alerts", params)


def acknowledge(alert_id: int) -> dict:
    return post(f"/api/alerts/{alert_id}/ack")


def processes(limit: int = 200) -> dict:
    return get("/api/host/processes", {"limit": limit})


def predictions() -> dict:
    return get("/api/forecasts")


def actions() -> dict:
    return get("/api/actions")


def action_policy() -> dict:
    return get("/api/actions/policy")


def action(action_id: int) -> dict:
    return get(f"/api/actions/{action_id}")


def propose_action(payload: dict[str, Any]) -> dict:
    return post_json("/api/actions/propose", payload)


def approve_action(action_id: int, actor: str = "dashboard") -> dict:
    return post_json(f"/api/actions/{action_id}/approve", {"actor": actor})


def reject_action(action_id: int, actor: str = "dashboard", note: str = "") -> dict:
    return post_json(f"/api/actions/{action_id}/reject", {"actor": actor, "note": note})


def rollback_action(action_id: int, actor: str = "dashboard", note: str = "") -> dict:
    return post_json(f"/api/actions/{action_id}/rollback", {"actor": actor, "note": note})
