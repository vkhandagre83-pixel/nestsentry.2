"""YAML-backed settings loader with environment overrides.

Source of truth: config/*.yaml
Overrides:       environment variables (NETSENTRY_*)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[2]
CONFIG_DIR = PROJECT_ROOT / "config"


def _load_dotenv(env_file: Path | None = None) -> None:
    """Load .env (optional); real environment variables always win.

    The documented "copy .env.example to .env" claim did not work before, because
    python-dotenv was never called. override=False keeps CI/terminal environment
    variables at a higher priority than the file.
    """
    try:
        from dotenv import load_dotenv
    except ImportError:  # pragma: no cover - optional dependency
        return
    path = env_file or (PROJECT_ROOT / ".env")
    if path.exists():
        load_dotenv(path, override=False)


def _env(name: str, default: Any) -> Any:
    raw = os.getenv(name)
    if raw is None or raw == "":
        return default
    if isinstance(default, bool):
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    if isinstance(default, int) and not isinstance(default, bool):
        try:
            return int(raw)
        except ValueError:
            return default
    if isinstance(default, float):
        try:
            return float(raw)
        except ValueError:
            return default
    return raw


def load_yaml(name: str) -> dict[str, Any]:
    path = CONFIG_DIR / name
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} must have a top-level YAML mapping")
    return data


# --------------------------------------------------------------------------- #
# sub-settings
# --------------------------------------------------------------------------- #
@dataclass(slots=True)
class PathSettings:
    data_dir: Path
    database: Path
    log_file: Path
    models_dir: Path
    evidence_dir: Path
    baseline_dir: Path

    def ensure(self) -> None:
        for path in (
            self.data_dir,
            self.database.parent,
            self.log_file.parent,
            self.models_dir,
            self.evidence_dir,
            self.baseline_dir,
        ):
            path.mkdir(parents=True, exist_ok=True)


@dataclass(slots=True)
class RuntimeSettings:
    queue_maxsize: int = 20000
    batch_flush_seconds: float = 1.0
    evaluation_interval_seconds: float = 1.0
    health_interval_seconds: float = 5.0
    host_sample_interval_seconds: float = 5.0
    socket_refresh_seconds: float = 2.0
    feature_window_max_seconds: int = 600
    alert_cooldown_seconds: int = 60


@dataclass(slots=True)
class ApiSettings:
    enable: bool = True
    host: str = "127.0.0.1"
    port: int = 8000
    # Optional bearer token. Empty (default) = auth off, loopback only.
    # Only read from the environment (NETSENTRY_API_TOKEN), so the token is never committed.
    token: str = ""


@dataclass(slots=True)
class DashboardSettings:
    api_base_url: str = "http://127.0.0.1:8000"
    refresh_seconds: int = 3
    page_size: int = 200


@dataclass(slots=True)
class AnomalySettings:
    enabled: bool = True
    algorithm: str = "isolation_forest"
    min_samples: int = 300
    retrain_interval_seconds: int = 120
    contamination: float = 0.05
    n_estimators: int = 100
    random_state: int = 42


@dataclass(slots=True)
class RiskSettings:
    weight_rule: float = 0.40
    weight_anomaly: float = 0.30
    weight_forecast: float = 0.30
    low_max: float = 40.0
    medium_max: float = 70.0
    high_max: float = 90.0


@dataclass(slots=True)
class PrivacySettings:
    hash_identifiers: bool = False
    truncate_identifiers: bool = False
    evidence_retention_days: int = 7
    store_payload: bool = False
    redact_url_secrets: bool = True


@dataclass(slots=True)
class CaptureSettings:
    interface: str = "auto"
    ip_hint: str = ""
    fallback_interface_names: list[str] = field(default_factory=list)
    promiscuous: bool = True
    bpf_filter: str = "ip or ip6"
    snaplen: int = 128
    buffer_size: int = 2097152
    parse_dns: bool = True
    parse_http: bool = True
    parse_tls: bool = True
    max_metadata_string: int = 256
    flow_idle_timeout_seconds: int = 30
    flow_max_duration_seconds: int = 300
    max_flows_in_memory: int = 50000
    max_capture_retries: int = 5
    replay_speed: float = 0.0
    replay_loop: bool = False
    replay_retime: bool = True
    require_admin_notice: bool = True


@dataclass(slots=True)
class Settings:
    name: str = "NetSentry"
    version: str = "0.1.0"
    environment: str = "lab"
    mode: str = "monitor-only"
    timezone: str = "Asia/Kolkata"
    paths: PathSettings = None  # type: ignore[assignment]
    runtime: RuntimeSettings = field(default_factory=RuntimeSettings)
    api: ApiSettings = field(default_factory=ApiSettings)
    dashboard: DashboardSettings = field(default_factory=DashboardSettings)
    capture: CaptureSettings = field(default_factory=CaptureSettings)
    anomaly: AnomalySettings = field(default_factory=AnomalySettings)
    risk: RiskSettings = field(default_factory=RiskSettings)
    privacy: PrivacySettings = field(default_factory=PrivacySettings)
    rules_config: dict[str, Any] = field(default_factory=dict)
    assets: dict[str, Any] = field(default_factory=dict)
    forecasting: dict[str, Any] = field(default_factory=dict)
    prevention: dict[str, Any] = field(default_factory=dict)
    project_root: Path = PROJECT_ROOT

    def as_public_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "environment": self.environment,
            "mode": self.mode,
            "interface": self.capture.interface,
            "ip_hint": self.capture.ip_hint,
            "database": str(self.paths.database),
            "api": f"http://{self.api.host}:{self.api.port}",
            "anomaly_enabled": self.anomaly.enabled,
        }


# --------------------------------------------------------------------------- #
# loader
# --------------------------------------------------------------------------- #
def _resolve(raw: str, root: Path) -> Path:
    path = Path(raw)
    return path if path.is_absolute() else (root / path)


@lru_cache(maxsize=1)
def load_settings() -> Settings:
    _load_dotenv()
    app = load_yaml("settings.yaml")
    paths = app.get("paths", {}) or {}
    runtime = app.get("runtime", {}) or {}
    api = app.get("api", {}) or {}
    dash = app.get("dashboard", {}) or {}
    detection = (app.get("detection", {}) or {}).get("anomaly", {}) or {}
    risk = app.get("risk", {}) or {}
    weights = risk.get("weights", {}) or {}
    bands = risk.get("severity_bands", {}) or {}
    privacy = app.get("privacy", {}) or {}
    cap = load_yaml("capture.yaml")
    replay = cap.get("replay", {}) or {}

    root = PROJECT_ROOT
    path_settings = PathSettings(
        data_dir=_resolve(paths.get("data_dir", "data"), root),
        database=_resolve(_env("NETSENTRY_DB", paths.get("database", "data/netsentry.db")), root),
        log_file=_resolve(paths.get("log_file", "logs/netsentry.log"), root),
        models_dir=_resolve(paths.get("models_dir", "models"), root),
        evidence_dir=_resolve(paths.get("evidence_dir", "data/evidence"), root),
        baseline_dir=_resolve(paths.get("baseline_dir", "data/baseline"), root),
    )

    settings = Settings(
        name=app.get("app", {}).get("name", "NetSentry"),
        version=app.get("app", {}).get("version", "0.1.0"),
        environment=app.get("app", {}).get("environment", "lab"),
        mode=str(_env("NETSENTRY_MODE", app.get("app", {}).get("mode", "monitor-only"))),
        timezone=app.get("app", {}).get("timezone", "Asia/Kolkata"),
        paths=path_settings,
        runtime=RuntimeSettings(
            queue_maxsize=int(runtime.get("queue_maxsize", 20000)),
            batch_flush_seconds=float(runtime.get("batch_flush_seconds", 1.0)),
            evaluation_interval_seconds=float(runtime.get("evaluation_interval_seconds", 1.0)),
            health_interval_seconds=float(runtime.get("health_interval_seconds", 5.0)),
            host_sample_interval_seconds=float(runtime.get("host_sample_interval_seconds", 5.0)),
            socket_refresh_seconds=float(runtime.get("socket_refresh_seconds", 2.0)),
            feature_window_max_seconds=int(runtime.get("feature_window_max_seconds", 600)),
            alert_cooldown_seconds=int(runtime.get("alert_cooldown_seconds", 60)),
        ),
        api=ApiSettings(
            enable=bool(api.get("enable", True)),
            host=str(_env("NETSENTRY_API_HOST", api.get("host", "127.0.0.1"))),
            port=int(_env("NETSENTRY_API_PORT", api.get("port", 8000))),
            token=str(_env("NETSENTRY_API_TOKEN", "") or "").strip(),
        ),
        dashboard=DashboardSettings(
            api_base_url=str(dash.get("api_base_url", "http://127.0.0.1:8000")),
            refresh_seconds=int(dash.get("refresh_seconds", 3)),
            page_size=int(dash.get("page_size", 200)),
        ),
        capture=CaptureSettings(
            interface=str(_env("NETSENTRY_INTERFACE", cap.get("interface", "auto"))),
            ip_hint=str(_env("NETSENTRY_IP_HINT", cap.get("ip_hint", ""))),
            fallback_interface_names=list(cap.get("fallback_interface_names") or []),
            promiscuous=bool(cap.get("promiscuous", True)),
            bpf_filter=str(cap.get("bpf_filter", "ip or ip6")),
            snaplen=int(cap.get("snaplen", 128)),
            buffer_size=int(cap.get("buffer_size", 2097152)),
            parse_dns=bool(cap.get("parse_dns", True)),
            parse_http=bool(cap.get("parse_http", True)),
            parse_tls=bool(cap.get("parse_tls", True)),
            max_metadata_string=int(cap.get("max_metadata_string", 256)),
            flow_idle_timeout_seconds=int(cap.get("flow_idle_timeout_seconds", 30)),
            flow_max_duration_seconds=int(cap.get("flow_max_duration_seconds", 300)),
            max_flows_in_memory=int(cap.get("max_flows_in_memory", 50000)),
            max_capture_retries=int(cap.get("max_capture_retries", 5)),
            replay_speed=float(replay.get("speed", 0.0)),
            replay_loop=bool(replay.get("loop", False)),
            replay_retime=bool(replay.get("retime", True)),
            require_admin_notice=bool(cap.get("require_admin_notice", True)),
        ),
        anomaly=AnomalySettings(
            enabled=bool(detection.get("enabled", True)),
            algorithm=str(detection.get("algorithm", "isolation_forest")),
            min_samples=int(detection.get("min_samples", 300)),
            retrain_interval_seconds=int(detection.get("retrain_interval_seconds", 120)),
            contamination=float(detection.get("contamination", 0.05)),
            n_estimators=int(detection.get("n_estimators", 100)),
            random_state=int(detection.get("random_state", 42)),
        ),
        risk=RiskSettings(
            weight_rule=float(weights.get("rule", 0.40)),
            weight_anomaly=float(weights.get("anomaly", 0.30)),
            weight_forecast=float(weights.get("forecast", 0.30)),
            low_max=float(bands.get("low_max", 40)),
            medium_max=float(bands.get("medium_max", 70)),
            high_max=float(bands.get("high_max", 90)),
        ),
        privacy=PrivacySettings(
            hash_identifiers=bool(privacy.get("hash_identifiers", False)),
            truncate_identifiers=bool(privacy.get("truncate_identifiers", False)),
            evidence_retention_days=int(privacy.get("evidence_retention_days", 7)),
            store_payload=False,
            redact_url_secrets=bool(privacy.get("redact_url_secrets", True)),
        ),
        rules_config=load_yaml("detection_rules.yaml"),
        assets=load_yaml("assets.yaml"),
        forecasting=load_yaml("forecasting.yaml"),
        prevention=load_yaml("prevention_policy.yaml"),
    )
    path_settings.ensure()
    return settings


def reset_settings_cache() -> None:
    load_settings.cache_clear()
