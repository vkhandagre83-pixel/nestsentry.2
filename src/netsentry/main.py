"""NetSentry runtime: capture -> parse -> correlate -> features -> detect -> store.

This module wires all components into threads and provides the CLI:

    python run_netsentry.py run          # capture + detection + API
    python run_netsentry.py api          # REST API only (reads the DB)
    python run_netsentry.py replay --pcap file.pcap
    python run_netsentry.py doctor       # environment check
    python run_netsentry.py init-db
    python run_netsentry.py interfaces
    python run_netsentry.py evaluate     # Phase 4 acceptance report
"""

from __future__ import annotations

import argparse
import os
from collections import OrderedDict
import platform
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

from .api.app import create_app
from .capture.capture_health import CaptureHealth
from .capture.flow_aggregator import FlowAggregator
from .capture.packet_parser import PacketParser
from .capture.queue_manager import BoundedQueue
from .capture.sniffer import Sniffer, list_interfaces, npcap_admin_only, resolve_interface
from .correlation.event_normalizer import Observation, normalize_packet
from .correlation.sequence_builder import SequenceBuilder, event_label
from .database import configure, init_db
from .detection.anomaly_detector import AnomalyDetector
from .detection.detection_service import DetectionService
from .detection.rule_engine import RuleEngine
from .features.baseline_features import BaselineTracker
from .features.feature_engine import FeatureEngine
from .forecasting.forecast_service import ForecastService
from .host.host_event_builder import build_host_samples
from .host.process_collector import ProcessCollector
from .host.resource_collector import ResourceCollector
from .host.socket_collector import SocketCollector
from .logging_setup import get_logger, setup_logging
from .prevention.service import PreventionService
from .risk.risk_engine import RiskEngine
from .risk.severity_engine import SeverityEngine
from .schemas import AlertDraft, PacketRecord
from .settings import Settings, load_settings
from .storage.alert_repository import AlertRepository
from .storage.event_repository import EventRepository
from .utils import now_ts

log = get_logger("runtime")


# --------------------------------------------------------------------------- #
# state exposed to the API
# --------------------------------------------------------------------------- #
class RuntimeState:
    """Live runtime handles handed to FastAPI."""

    def __init__(
        self,
        settings: Settings,
        health: CaptureHealth,
        queue: BoundedQueue,
        features: FeatureEngine,
        detection: DetectionService,
        rules: RuleEngine,
        sockets: SocketCollector,
        forecasts: ForecastService | None = None,
        prevention: PreventionService | None = None,
    ) -> None:
        self.settings = settings
        self.health = health
        self.queue = queue
        self.features = features
        self.detection = detection
        self.rules = rules
        self.sockets = sockets
        self.forecasts = forecasts
        self.prevention = prevention


# --------------------------------------------------------------------------- #
# runtime
# --------------------------------------------------------------------------- #
class NetSentryRuntime:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or load_settings()
        self.log = setup_logging(self.settings.paths.log_file)
        configure(self.settings.paths.database)
        init_db(self.settings.paths.database)

        self.health = CaptureHealth()
        self.health.mode = self.settings.mode
        self.queue = BoundedQueue(self.settings.runtime.queue_maxsize)
        self.parser = PacketParser(self.settings.capture)
        self.flow_agg = FlowAggregator(
            idle_timeout_seconds=self.settings.capture.flow_idle_timeout_seconds,
            max_duration_seconds=self.settings.capture.flow_max_duration_seconds,
            max_flows=self.settings.capture.max_flows_in_memory,
        )
        self.sockets = SocketCollector(self.settings.runtime.socket_refresh_seconds)
        # flow-key (canonical) -> how many packets got a per-packet PID (for the
        # flow-close backfill). Bounded: evicted flows never close, so their keys
        # are never popped - the OrderedDict cap evicts them instead.
        self._pid_hits: OrderedDict[tuple, int] = OrderedDict()
        self._pid_hits_max = max(1000, int(self.settings.capture.max_flows_in_memory))
        self.baseline = BaselineTracker(self.settings.paths.baseline_dir / "destination_baseline.json")
        self.features = FeatureEngine(
            max_window_seconds=self.settings.runtime.feature_window_max_seconds,
            baseline=self.baseline,
        )
        self.sequences = SequenceBuilder(20)
        self.rules = RuleEngine(
            self.settings.rules_config, self.settings.runtime.alert_cooldown_seconds
        )
        self.anomaly = AnomalyDetector(self.settings.anomaly, self.settings.paths.models_dir)
        self.risk = RiskEngine(self.settings.risk)
        self.severity = SeverityEngine(self.settings.risk)
        self.forecasts = ForecastService(self.settings, self.features, self.sequences)
        self.prevention = PreventionService(self.settings)
        self.detection = DetectionService(
            self.features,
            self.rules,
            self.anomaly,
            self.risk,
            self.severity,
            on_alert=self._persist_alerts,
            forecast_lookup=self.forecasts.active_probabilities,
        )
        self.events = EventRepository()
        self.alerts = AlertRepository()
        self.processes = ProcessCollector()
        self.resources = ResourceCollector()
        self.sniffer = Sniffer(self.settings.capture, self._enqueue, self.health)
        self._iface_name = self.sniffer.iface.name if self.sniffer.iface else ""
        self.state = RuntimeState(
            self.settings,
            self.health,
            self.queue,
            self.features,
            self.detection,
            self.rules,
            self.sockets,
            self.forecasts,
            self.prevention,
        )

        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._api_server = None
        self._api_thread: threading.Thread | None = None
        self._api_process: subprocess.Popen | None = None
        self._last_maintenance = 0.0
        self.started_at = now_ts()

    # ------------------------------------------------------------- lifecycle --
    def start(self, start_capture: bool = True) -> None:
        self.log.info(
            "%s v%s start - mode=%s interface=%s",
            self.settings.name,
            self.settings.version,
            self.settings.mode,
            self.sniffer.iface.label() if self.sniffer.iface else "none",
        )
        self.log.info("Rules: %d | DB: %s", len(self.rules.rules), self.settings.paths.database)

        self.sockets.start()
        self._spawn("processor", self._processor_loop)
        self._spawn("detector", self._detector_loop)
        self._spawn("host", self._host_loop)
        self._spawn("health", self._health_loop)
        if self.forecasts.ready:
            self._spawn("forecast", self._forecast_loop)
        self._spawn("prevention", self._prevention_loop)
        if self.settings.api.enable:
            self._start_api()
        if start_capture:
            self._spawn("capture", self.sniffer.run)

    def _spawn(self, name: str, target) -> None:
        thread = threading.Thread(target=target, name=f"netsentry-{name}", daemon=True)
        thread.start()
        self._threads.append(thread)

    def stop(self) -> None:
        if self._stop.is_set():
            return
        self.log.info("Shutdown starting...")
        self._stop.set()
        self.sniffer.stop()
        # The socket sampler runs its own thread (not in self._threads), so it must be
        # stopped separately - otherwise psutil polling keeps running after
        # shutdown/replay.
        self.sockets.stop()
        self.queue.close()

        if self._api_server is not None:
            self._api_server.should_exit = True
        if self._api_process is not None and self._api_process.poll() is None:
            self._api_process.terminate()
            try:
                self._api_process.wait(timeout=5)
            except Exception:
                self._api_process.kill()

        for thread in self._threads:
            thread.join(timeout=5.0)

        try:
            pending = self.flow_agg.drain()
            if pending:
                self.events.add_flows(pending)
                self.health.record_flow(len(pending))
        except Exception as exc:  # pragma: no cover
            self.log.debug("final flow flush fail: %s", exc)

        self.baseline.save()
        self.anomaly.save()
        snapshot = self.health.snapshot()
        self.log.info(
            "Shutdown complete - packets=%s flows=%s alerts=%s dropped=%s",
            snapshot["packets_seen"],
            snapshot["flows_seen"],
            snapshot["alerts_raised"],
            snapshot["queue_dropped"],
        )

    def run_forever(self) -> None:
        self.start()
        try:
            while not self._stop.is_set():
                time.sleep(0.5)
        except KeyboardInterrupt:
            self.log.info("Ctrl+C received")
        finally:
            self.stop()

    # ---------------------------------------------------------------- api ---
    def _start_api(self) -> None:
        """Start the REST API in its own process.

        The capture + detection pipeline is CPU heavy on a busy LAN. When the API
        ran as a thread in this same Python process it waited behind capture for
        the GIL, so the dashboard timed out. A separate process reads the same
        SQLite database (WAL) and answers immediately; the capture health snapshot
        written by `_health_loop` keeps the live counters visible in API-only mode.
        """
        entry = Path(self.settings.project_root) / "run_netsentry.py"
        env = os.environ.copy()
        env["NETSENTRY_PARENT_PID"] = str(os.getpid())
        env["NETSENTRY_API_HOST"] = str(self.settings.api.host)
        env["NETSENTRY_API_PORT"] = str(self.settings.api.port)
        try:
            self._api_process = subprocess.Popen(
                [sys.executable, str(entry), "api"],
                cwd=str(self.settings.project_root),
                env=env,
            )
        except Exception as exc:  # pragma: no cover - fallback keeps the old behaviour
            self.log.warning("Separate API process failed (%s) - using in-process API", exc)
            import uvicorn

            app = create_app(self.settings, self.state)
            config = uvicorn.Config(
                app,
                host=self.settings.api.host,
                port=self.settings.api.port,
                log_level="warning",
                access_log=False,
            )
            self._api_server = uvicorn.Server(config)
            self._api_thread = threading.Thread(
                target=self._api_server.run, name="netsentry-api", daemon=True
            )
            self._api_thread.start()
        self.log.info("API: http://%s:%s/docs", self.settings.api.host, self.settings.api.port)

    # ------------------------------------------------------------- pipeline --
    def _enqueue(self, packet, iface_name: str = "") -> None:
        if not self.queue.put(packet):
            self.health.record_drop()

    def _processor_loop(self) -> None:
        while not self._stop.is_set():
            batch = self.queue.get_batch(max_items=500, timeout=0.5)
            for item in batch:
                if item is None:
                    return
                try:
                    self._process_item(item)
                except Exception as exc:  # pragma: no cover
                    self.health.record_error(f"process: {exc}")
                    self.log.debug("process item fail: %s", exc)

            try:
                closed = self.flow_agg.sweep()
                if closed:
                    self._flush_flows(closed)
            except Exception as exc:  # pragma: no cover
                self.log.debug("flow sweep fail: %s", exc)

    def _process_item(self, item) -> None:
        if isinstance(item, PacketRecord):
            record = item
        else:
            record = self.parser.parse(item, self._iface_name)
        if record is None:
            return

        # LAN multicast/broadcast between two remote hosts (direction "other") can
        # never belong to a local process. Looking it up caused a psutil
        # net_connections() refresh storm on busy networks (~6 calls/s) and burned
        # the CPU that the API and detection need. Local traffic is still looked up.
        if record.process_pid is None and record.direction != "other":
            pid, name = self.sockets.lookup_or_refresh(
                record.src_ip,
                record.src_port,
                record.dst_ip,
                record.dst_port,
                record.protocol,
                # do not match an outbound flow to a local listener (wrong PID)
                allow_listen_fallback=(record.direction != "outbound"),
            )
            if pid is not None:
                record.process_pid = pid
                record.process_name = name

        if record.process_pid is not None:
            self._note_pid_hit(
                FlowAggregator.make_key(
                    record.src_ip,
                    record.src_port,
                    record.dst_ip,
                    record.dst_port,
                    record.protocol,
                )
            )

        self.health.record_packet(record.length)
        observation = normalize_packet(record)
        self.features.ingest(observation)
        self.sequences.record("source_ip", observation.src_ip, observation.ts, event_label(observation))

        closed = self.flow_agg.add(record)
        if closed:
            self._flush_flows(closed)

    def _note_pid_hit(self, key: tuple) -> None:
        """Keep the per-flow PID hit count bounded (evicted flows never close)."""
        self._pid_hits[key] = self._pid_hits.get(key, 0) + 1
        self._pid_hits.move_to_end(key)
        while len(self._pid_hits) > self._pid_hits_max:
            self._pid_hits.popitem(last=False)

    def _flush_flows(self, flows) -> None:
        if not flows:
            return
        for flow in flows:
            try:
                self._attribute_flow_process(flow)
            except Exception as exc:  # pragma: no cover
                self.log.debug("flow process attribution fail: %s", exc)
        written = self.events.add_flows(flows)
        self.health.record_flow(written or len(flows))

    def _attribute_flow_process(self, flow) -> None:
        """On flow close, hand the pending process-entity bytes to that process.

        Sub-second connections (8 MB burst ~0.3s) me per-packet socket lookup race
        escapes: the connection closes before it appears in the psutil table, so the
        packets are ingested without a PID and `NS-EXFIL-001` (process entity) never
        reaches 5 MB. Here we build one synthetic observation from the flow bytes and
        feed it into the process entity - only when the per-packet attribution was
        incomplete.
        """
        key = FlowAggregator.make_key(
            flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port, flow.protocol
        )
        hits = self._pid_hits.pop(key, 0)
        if flow.direction == "other":
            # Remote-to-remote (LAN multicast/broadcast): no local process owns it.
            return

        if flow.process_pid is None:
            pid, name = self.sockets.lookup(
                flow.src_ip,
                flow.src_port,
                flow.dst_ip,
                flow.dst_port,
                flow.protocol,
                allow_listen_fallback=(flow.direction != "outbound"),
            )
            if pid is not None:
                flow.process_pid = pid
                flow.process_name = name
        if flow.process_pid is None:
            return

        outbound = flow.direction != "inbound"
        total_bytes = int(flow.bytes_out if outbound else flow.bytes_in)
        if total_bytes <= 0:
            return

        # Bytes are already counted for the packets per-packet attribution matched;
        # are already there; top up only the remaining part (so the total still
        # equals the flow bytes even with partial coverage).
        covered = max(0, min(int(hits), int(flow.packets)))
        missing_fraction = 1.0 - (covered / float(max(1, int(flow.packets))))
        length = int(total_bytes * missing_fraction)
        if length < 1024:  # below 1 KB the top-up is noise
            return

        self.features.ingest_process(
            Observation(
                ts=float(flow.ts_end),
                src_ip=flow.src_ip,
                dst_ip=flow.dst_ip,
                src_port=int(flow.src_port),
                dst_port=int(flow.dst_port),
                proto=flow.protocol,
                length=length,
                direction="outbound" if outbound else "inbound",
                flags="",
                dns_qname=flow.dns_qname,
                pid=int(flow.process_pid),
                process_name=flow.process_name,
                is_syn=False,
                is_ack=False,
                is_rst=False,
                is_fin=False,
                is_auth_port=False,
                is_admin_port=False,
            )
        )

    # -------------------------------------------------------------- detection --
    def _detector_loop(self) -> None:
        interval = self.settings.runtime.evaluation_interval_seconds
        while not self._stop.wait(interval):
            try:
                self.detection.tick()
                self.anomaly.maybe_fit()
                self._maintenance()
            except Exception as exc:  # pragma: no cover
                self.health.record_error(f"detection: {exc}")
                self.log.exception("detection tick fail: %s", exc)

    def _persist_alerts(self, drafts: list[AlertDraft]) -> None:
        ids = self.alerts.add_alerts(drafts)
        self.health.record_alert(len(drafts))
        # The DB write can partially fail (some ids are returned), so we read the ids
        # back and strict-zip them - otherwise the alert log and rows would mismatch.
        padded = list(ids) + [None] * (len(drafts) - len(ids))
        for draft, alert_id in zip(drafts, padded, strict=True):
            self.log.warning(
                "ALERT #%s [%s] risk=%.1f %s -> %s",
                alert_id,
                draft.severity.upper(),
                draft.risk_score,
                draft.rule_id,
                draft.title,
            )

    def _maintenance(self) -> None:
        now = now_ts()
        if now - self._last_maintenance < 30:
            return
        self._last_maintenance = now
        self.features.prune()
        self.sequences.prune(now - 600)
        self.baseline.save()
        removed = self.events.purge_old(self.settings.privacy.evidence_retention_days)
        if removed:
            self.log.info("Retention purge: %d purane rows hatae", removed)

    # ------------------------------------------------------------------ host --
    def _host_loop(self) -> None:
        interval = self.settings.runtime.host_sample_interval_seconds
        while not self._stop.wait(interval):
            try:
                samples = self.processes.sample(self.sockets.connection_counts)
                rows = build_host_samples(samples, min_cpu=0.5)
                if rows:
                    self.events.add_host_samples(rows)
            except Exception as exc:  # pragma: no cover
                self.log.debug("host sample fail: %s", exc)

    # -------------------------------------------------------------- forecast --
    def _forecast_loop(self) -> None:
        interval = self.forecasts.interval_seconds
        # let some data arrive first, then take the first prediction
        if self._stop.wait(min(10.0, interval)):
            return
        while not self._stop.is_set():
            try:
                result = self.forecasts.tick()
                if result.get("primary_risk"):
                    primary = result["primary_risk"]
                    self.log.info(
                        "Forecast: primary risk %s on %s (P=%.2f, priority=%.1f)",
                        primary["risk_class"],
                        primary["entity_key"],
                        primary["probability"],
                        primary["priority"],
                    )
            except Exception as exc:  # pragma: no cover
                self.log.exception("forecast tick fail: %s", exc)
            if self._stop.wait(interval):
                return

    # ------------------------------------------------------------- prevention --
    def _prevention_loop(self) -> None:
        """Active forecasts -> proposals, plus auto-rollback of TTL-expired actions."""
        interval = 30.0
        if self._stop.wait(5.0):
            return
        while not self._stop.is_set():
            try:
                if self.prevention.enabled:
                    created = self.prevention.tick(self.forecasts.result())
                    for row in created:
                        self.log.warning(
                            "Prevention proposal #%s: %s on %s (tier=%s) - approval pending",
                            row.get("id"),
                            row.get("action"),
                            row.get("entity_key"),
                            row.get("tier"),
                        )
                upkeep = self.prevention.maintain()
                if upkeep["stale_recovered"]:
                    self.log.warning(
                        "%d stale in-flight action(s) resolved on timeout",
                        upkeep["stale_recovered"],
                    )
                if upkeep["rolled_back"]:
                    self.log.info("%d action(s) auto-rolled back on TTL", upkeep["rolled_back"])
            except Exception as exc:  # pragma: no cover
                self.log.exception("prevention loop fail: %s", exc)
            if self._stop.wait(interval):
                return

    # ---------------------------------------------------------------- health --
    def _health_loop(self) -> None:
        interval = self.settings.runtime.health_interval_seconds
        while not self._stop.wait(interval):
            try:
                snapshot = self.health.snapshot()
                resources = self.resources.snapshot()
                payload = {
                    "ts": now_ts(),
                    "mode": self.settings.mode,
                    "interface": snapshot.get("interface", ""),
                    "packets_seen": snapshot["packets_seen"],
                    "flows_seen": snapshot["flows_seen"],
                    "alerts_raised": snapshot["alerts_raised"],
                    "queue_depth": self.queue.depth,
                    "queue_dropped": snapshot["queue_dropped"],
                    "capture_errors": snapshot["capture_errors"],
                    "packets_per_second": snapshot["packets_per_second"],
                    "cpu_percent": resources.get("cpu_percent", 0.0),
                    "memory_percent": resources.get("memory_percent", 0.0),
                }
                self.events.add_health_snapshot(payload)
            except Exception as exc:  # pragma: no cover
                self.log.debug("health loop fail: %s", exc)

    # ---------------------------------------------------------------- replay --
    def replay(self, pcap_path: str | Path) -> None:
        self.run_forever_replay(pcap_path)

    def run_forever_replay(self, pcap_path: str | Path) -> None:
        self.log.info("Replay mode: %s", pcap_path)
        self.sockets.start()
        self._spawn("processor", self._processor_loop)
        self._spawn("detector", self._detector_loop)
        if self.settings.api.enable:
            self._start_api()
        try:
            processed = self.sniffer.run_replay(pcap_path, self.parser)
            self.log.info("Replay packets processed: %d", processed)
            self._stop.wait(2.0)
        finally:
            self.stop()


# --------------------------------------------------------------------------- #
# doctor
# --------------------------------------------------------------------------- #
def _check(is_ok: bool, label: str, detail: str = "") -> tuple[bool, str, str]:
    return is_ok, label, detail


def run_doctor(settings: Settings | None = None) -> int:
    """Verify the environment - capture, permissions, deps, DB, port."""
    settings = settings or load_settings()
    setup_logging(None, "WARNING")
    checks: list[tuple[bool, str, str]] = []

    py = sys.version_info
    checks.append(_check(py >= (3, 10), "Python >= 3.10", f"{platform.python_version()} ({sys.executable})"))

    deps = [
        ("scapy", "scapy"),
        ("psutil", "psutil"),
        ("sqlalchemy", "SQLAlchemy"),
        ("fastapi", "FastAPI"),
        ("uvicorn", "uvicorn"),
        ("yaml", "PyYAML"),
        ("sklearn", "scikit-learn"),
        ("numpy", "numpy"),
        ("pandas", "pandas"),
        ("streamlit", "streamlit"),
        ("httpx", "httpx"),
    ]
    missing = []
    for module, label in deps:
        try:
            __import__(module)
        except Exception:
            missing.append(label)
    checks.append(_check(not missing, "Python dependencies", "all installed" if not missing else f"missing: {', '.join(missing)}"))

    if platform.system() == "Windows":
        wpcap = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "wpcap.dll"
        checks.append(_check(wpcap.exists(), "Npcap driver (wpcap.dll)", str(wpcap)))
    else:
        checks.append(_check(True, "libpcap", "Windows-specific check skip"))

    is_admin = False
    if platform.system() == "Windows":
        try:
            import ctypes

            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_admin = False
    else:
        is_admin = os.geteuid() == 0 if hasattr(os, "geteuid") else False
    admin_only = npcap_admin_only() if platform.system() == "Windows" else None
    capture_blocked = bool(admin_only) and not is_admin

    if is_admin:
        admin_detail = "yes (full socket/prevention visibility)"
    elif capture_blocked:
        admin_detail = "no - Npcap AdminOnly=1; 'run' asks Windows for Administrator rights"
    else:
        admin_detail = "no - capture works, but process correlation and prevention stay limited"
    checks.append(_check(True, "Administrator rights", admin_detail))

    if platform.system() == "Windows":
        if admin_only is None:
            npcap_detail = "unknown (registry key not readable)"
        elif admin_only:
            npcap_detail = (
                "AdminOnly=1 - elevated shell required to capture"
                if not is_admin
                else "AdminOnly=1 (this shell is elevated - capture allowed)"
            )
        else:
            npcap_detail = "AdminOnly=0 - any user can capture"
        checks.append(_check(not capture_blocked, "Npcap access mode", npcap_detail))

    try:
        interfaces = list_interfaces()
        selected = resolve_interface(settings.capture)
        listing = "; ".join(iface.label() for iface in interfaces if iface.ips) or "no interface with an IP"
        checks.append(_check(selected is not None, "Capture interface", f"selected={selected.label() if selected else 'NONE'} | available: {listing}"))
        if selected is not None and selected.is_loopback and capture_blocked:
            checks.append(
                _check(
                    False,
                    "Capture adapter visible",
                    "only loopback - the real adapter is hidden until the shell is elevated",
                )
            )
    except Exception as exc:
        checks.append(_check(False, "Capture interface", f"error: {exc}"))

    try:
        settings.paths.ensure()
        probe = settings.paths.data_dir / ".write_test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        checks.append(_check(True, "Data directory writable", str(settings.paths.data_dir)))
    except Exception as exc:
        checks.append(_check(False, "Data directory writable", str(exc)))

    try:
        init_db(settings.paths.database)
        checks.append(_check(True, "Database schema", str(settings.paths.database)))
    except Exception as exc:
        checks.append(_check(False, "Database schema", str(exc)))

    engine = RuleEngine(settings.rules_config)
    checks.append(
        _check(len(engine.rules) > 0, "Detection rules", f"{len(engine.rules)} rules loaded")
    )

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.4)
            free = sock.connect_ex((settings.api.host, settings.api.port)) != 0
        checks.append(
            _check(free, "API port", f"{settings.api.host}:{settings.api.port} " + ("free" if free else "already in use"))
        )
    except Exception as exc:
        checks.append(_check(False, "API port", str(exc)))

    warnings = [c for c in checks if "prevention limited" in c[2] or capture_blocked]
    width = max(len(c[1]) for c in checks) + 2

    print("\n" + "=" * 78)
    print(" NetSentry doctor - environment check")
    print("=" * 78)
    for ok, label, detail in checks:
        mark = "OK  " if ok else "FAIL"
        print(f" [{mark}] {label.ljust(width)} {detail}")
    print("=" * 78)
    failed = [c for c in checks if not c[0]]
    print(f" {len(checks) - len(failed)}/{len(checks)} checks pass")
    if warnings:
        print(" Note: without Administrator rights the Npcap driver (AdminOnly=1) hides")
        print("       every real adapter, so live capture stays idle. Replay, evaluate,")
        print("       the API and the dashboard work normally.")
        print("       Fix: run 'python run_netsentry.py run' - it now asks Windows for")
        print("       Administrator rights itself, so capture starts after one approval.")
    print("=" * 78 + "\n")
    return 0 if not failed else 1


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def _watch_parent_process() -> None:
    """Exit the read-only API when the capture runtime that started it is gone.

    The runtime sets NETSENTRY_PARENT_PID when it spawns `api`. Without this, a
    crashed or force-killed runtime would leave an orphan API holding the port.
    """
    raw = os.environ.get("NETSENTRY_PARENT_PID", "").strip()
    if not raw.isdigit():
        return
    parent_pid = int(raw)

    def _watch() -> None:
        import psutil

        while True:
            time.sleep(2.0)
            try:
                if not psutil.pid_exists(parent_pid):
                    os._exit(0)
            except Exception:
                return

    threading.Thread(target=_watch, name="netsentry-api-parent-watch", daemon=True).start()


def is_admin() -> bool:
    """True when this process can open Npcap adapters."""
    if platform.system() == "Windows":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return bool(getattr(os, "geteuid", lambda: 1)() == 0)


def relaunch_elevated(argv: list[str]) -> bool:
    """Start this same command again through the Windows UAC prompt.

    Npcap is often installed with AdminOnly=1. It then hides every real adapter
    from a normal user, so live capture cannot open a device. Asking the OS for
    Administrator rights here keeps the driver secure (no registry change) and
    lets `run` capture on a normal double-click.
    """
    if platform.system() != "Windows":
        return False
    try:
        import ctypes

        script = Path(sys.argv[0]).resolve()
        params = subprocess.list2cmdline([str(script), *argv])
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", sys.executable, params, str(script.parent), 1
        )
        return int(rc) > 32
    except Exception as exc:  # pragma: no cover - platform specific
        log.error("Elevation failed: %s", exc)
        return False


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netsentry",
        description="NetSentry - local network telemetry, detection and monitoring lab",
    )
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("api", help="start the REST API only (DB read)")
    sub.add_parser("doctor", help="environment check")
    sub.add_parser("init-db", help="create the database schema")
    sub.add_parser("interfaces", help="list capture interfaces")
    sub.add_parser("rules", help="show the loaded detection rules")

    replay = sub.add_parser("replay", help="replay a pcap file")
    replay.add_argument("--pcap", required=True, help="path to a pcap/pcapng file")
    replay.add_argument("--speed", type=float, default=0.0, help="0=fast, 1=real-time, 4=4x")

    run = sub.add_parser("run", help="start capture + detection + API")
    run.add_argument("--no-api", action="store_true", help="disable the API")
    run.add_argument(
        "--no-elevate",
        action="store_true",
        help="do not ask Windows for Administrator rights (no live capture)",
    )

    evaluate = sub.add_parser(
        "evaluate",
        help="acceptance report: score labelled pcaps through the real pipeline (Phase 4)",
    )
    evaluate.add_argument(
        "--dir", default=None, help="directory of labelled runs (default: data/attack_runs)"
    )
    evaluate.add_argument(
        "--scenario", action="append", help="evaluate only these scenario(s) (repeatable)"
    )
    evaluate.add_argument(
        "--limit", type=int, default=None, help="how many runs per scenario (default: all)"
    )
    evaluate.add_argument("--pcap", default=None, help="a single ad-hoc pcap (with --label)")
    evaluate.add_argument("--label", default="adhoc", help="scenario label for --pcap")
    evaluate.add_argument(
        "--out", default=None, help="Markdown report path (JSON is written under the same name)"
    )
    evaluate.add_argument(
        "--speed",
        type=float,
        default=0.0,
        help="0=as-fast (rate compress), 1.0=original rate (faithful, slow)",
    )
    evaluate.add_argument("--json", action="store_true", help="JSON summary on stdout")
    evaluate.add_argument("--config", default=None, help="alternate evaluation.yaml path")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "run"

    settings = load_settings()

    if command == "doctor":
        return run_doctor(settings)

    if command == "init-db":
        setup_logging(settings.paths.log_file)
        init_db(settings.paths.database)
        print(f"Database ready: {settings.paths.database}")
        return 0

    if command == "interfaces":
        setup_logging(None, "WARNING")
        selected = resolve_interface(settings.capture)
        print("\nAvailable capture interfaces:")
        for iface in list_interfaces():
            marker = "->" if selected and iface.name == selected.name else "  "
            print(f" {marker} {iface.label():<45} {iface.description}")
            if iface.device() != iface.name:
                print(f"    {'':<45} device={iface.device()}")
        print(f"\nSelected: {selected.label() if selected else 'NONE'}")
        print("Tip: set ip_hint or interface in config/capture.yaml.\n")
        return 0

    if command == "rules":
        setup_logging(None, "WARNING")
        engine = RuleEngine(settings.rules_config)
        print(f"\n{len(engine.rules)} rules loaded from config/detection_rules.yaml\n")
        for rule in engine.rules:
            print(
                f" {rule['id']:<14} {rule['entity']:<14} {rule['window_seconds']:>4}s  "
                f"{rule.get('severity_hint', 'medium'):<9} {rule['name']}"
            )
        print()
        return 0

    if command == "evaluate":
        from .evaluation import cli as evaluation_cli

        return evaluation_cli.run(args, settings)

    if command == "api":
        import uvicorn

        setup_logging(settings.paths.log_file)
        init_db(settings.paths.database)
        _watch_parent_process()
        app = create_app(settings, state=None)
        uvicorn.run(app, host=settings.api.host, port=settings.api.port, log_level="info")
        return 0

    if command == "replay":
        runtime = NetSentryRuntime(settings)
        runtime.settings.capture.replay_speed = getattr(args, "speed", 0.0)
        runtime.run_forever_replay(args.pcap)
        return 0

    # default: run
    if (
        command == "run"
        and platform.system() == "Windows"
        and not getattr(args, "no_elevate", False)
        and not is_admin()
        and npcap_admin_only()
    ):
        print(
            "Npcap is set to AdminOnly=1, so live capture needs Administrator rights.\n"
            "Windows will ask for approval and restart NetSentry elevated."
        )
        if relaunch_elevated(list(sys.argv[1:] if argv is None else argv)):
            return 0
        print(
            "Elevation was refused, so NetSentry continues without live capture.\n"
            "The API and dashboard still work. Use --no-elevate to skip this prompt."
        )

    if getattr(args, "no_api", False):
        settings.api.enable = False
    runtime = NetSentryRuntime(settings)
    try:
        runtime.run_forever()
    except Exception as exc:  # pragma: no cover
        log.exception("Runtime fail: %s", exc)
        return 1
    return 0


def cli_entry() -> None:
    raise SystemExit(main())
