"""Rolling in-memory feature engine.

Every observation goes into three entities: source_ip, destination_ip and (if a
PID was resolved) process. Snapshots are built on demand, so detection can take
features for several windows from the same data.
"""

from __future__ import annotations

import threading
from collections import deque

from ..correlation.event_normalizer import Observation
from ..schemas import FeatureSnapshot
from ..utils import now_ts
from .baseline_features import BaselineTracker
from .dns_features import compute_dns_features
from .network_features import compute_network_features
from .process_features import compute_process_features

ENTITY_TYPES = ("source_ip", "destination_ip", "process")

# Packets can carry a timestamp slightly ahead of the wall clock (capture jitter).
# Anything further in the future is a clock jump, not part of the window: without
# this bound a backwards clock correction kept minutes of traffic "inside" a 10s
# window and produced flood / scan false positives.
FUTURE_SLACK_SECONDS = 1.0


class FeatureEngine:
    def __init__(
        self,
        max_window_seconds: int = 600,
        baseline: BaselineTracker | None = None,
        max_observations_per_entity: int = 6000,
    ) -> None:
        self.max_window = float(max_window_seconds)
        self.baseline = baseline
        self.max_per_entity = max_observations_per_entity
        self._store: dict[tuple[str, str], deque[Observation]] = {}
        self._last_ts: dict[tuple[str, str], float] = {}
        self._lock = threading.RLock()
        self.total_observations = 0

    # ----------------------------------------------------------------- ingest --
    def ingest(self, obs: Observation) -> None:
        with self._lock:
            self._append(("source_ip", obs.src_ip), obs)
            self._append(("destination_ip", obs.dst_ip), obs)
            if obs.pid is not None:
                self._append(("process", str(obs.pid)), obs)
            self.total_observations += 1
            if self.baseline is not None:
                self.baseline.observe(obs.dst_ip, obs.ts)

    def ingest_process(self, obs: Observation) -> None:
        """Add the observation to the process entity only (for the flow-close backfill)."""
        if obs.pid is None:
            return
        with self._lock:
            self._append(("process", str(obs.pid)), obs)

    def _append(self, key: tuple[str, str], obs: Observation) -> None:
        queue = self._store.get(key)
        if queue is None:
            queue = deque(maxlen=self.max_per_entity)
            self._store[key] = queue
        queue.append(obs)
        current = self._last_ts.get(key, 0.0)
        if obs.ts > current:
            self._last_ts[key] = obs.ts

    # --------------------------------------------------------------- snapshot --
    def snapshot(
        self, entity_type: str, entity_key: str, window_seconds: int, now: float | None = None
    ) -> FeatureSnapshot:
        reference = float(now if now is not None else now_ts())
        cutoff = reference - float(window_seconds)
        with self._lock:
            queue = self._store.get((entity_type, entity_key))
            if not queue:
                return FeatureSnapshot(entity_type, entity_key, window_seconds, {}, 0, reference)
            upper = reference + FUTURE_SLACK_SECONDS
            observations = [o for o in queue if cutoff <= o.ts <= upper]

        features: dict[str, float] = {}
        if entity_type in ("source_ip", "destination_ip"):
            features.update(compute_network_features(observations, entity_key, entity_type))
            features.update(compute_dns_features(observations))
        elif entity_type == "process":
            features.update(compute_process_features(observations, entity_key))
            features.update(compute_dns_features(observations))
            features["process_name"] = 0.0  # placeholder for the numeric vector

        if self.baseline is not None and entity_type == "source_ip":
            new_dst = sum(
                1 for ip in {o.dst_ip for o in observations} if self.baseline.is_new_in_window(ip, cutoff)
            )
            features["new_dst_ips"] = float(new_dst)

        return FeatureSnapshot(
            entity_type=entity_type,
            entity_key=entity_key,
            window_seconds=window_seconds,
            features=features,
            event_count=len(observations),
            ts=reference,
        )

    # ------------------------------------------------------------------- keys --
    def keys(
        self, entity_type: str, active_within_seconds: float | None = None, now: float | None = None
    ) -> list[str]:
        reference = float(now if now is not None else now_ts())
        cutoff = reference - (active_within_seconds if active_within_seconds is not None else self.max_window)
        with self._lock:
            result = [
                key
                for (etype, key), last in self._last_ts.items()
                if etype == entity_type and last >= cutoff
            ]
        return result

    def last_activity(self, entity_type: str, entity_key: str) -> float:
        with self._lock:
            return self._last_ts.get((entity_type, entity_key), 0.0)

    def process_name_for(self, pid: str) -> str | None:
        with self._lock:
            queue = self._store.get(("process", pid))
            if not queue:
                return None
            for obs in reversed(queue):
                if obs.process_name:
                    return obs.process_name
        return None

    def observations(
        self, entity_type: str, entity_key: str, window_seconds: int, now: float | None = None
    ) -> list[Observation]:
        reference = float(now if now is not None else now_ts())
        cutoff = reference - float(window_seconds)
        upper = reference + FUTURE_SLACK_SECONDS
        with self._lock:
            queue = self._store.get((entity_type, entity_key))
            return [o for o in queue if cutoff <= o.ts <= upper] if queue else []

    # ------------------------------------------------------------------ prune --
    def prune(self, now: float | None = None) -> int:
        now = now or now_ts()
        cutoff = now - self.max_window
        removed = 0
        with self._lock:
            for key in list(self._store.keys()):
                queue = self._store[key]
                while queue and queue[0].ts < cutoff:
                    queue.popleft()
                if not queue:
                    self._store.pop(key, None)
                    self._last_ts.pop(key, None)
                    removed += 1
        return removed

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "entities": len(self._store),
                "observations": self.total_observations,
                "source_ips": sum(1 for etype, _ in self._store if etype == "source_ip"),
                "destinations": sum(1 for etype, _ in self._store if etype == "destination_ip"),
                "processes": sum(1 for etype, _ in self._store if etype == "process"),
            }
