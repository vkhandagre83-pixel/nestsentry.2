from __future__ import annotations

import time

from netsentry.correlation.event_normalizer import Observation
from netsentry.features.feature_engine import FeatureEngine


def make_obs(
    ts: float,
    src: str = "192.168.56.50",
    dst: str = "192.168.56.1",
    dport: int = 22,
    sport: int | None = None,
    proto: str = "TCP",
    flags: str = "S",
    length: int = 60,
    pid: int | None = None,
    direction: str = "inbound",
) -> Observation:
    return Observation(
        ts=ts,
        src_ip=src,
        dst_ip=dst,
        src_port=sport if sport is not None else 40000 + dport,
        dst_port=dport,
        proto=proto,
        length=length,
        direction=direction,
        flags=flags,
        dns_qname=None,
        pid=pid,
        process_name="python.exe" if pid else None,
        is_syn="S" in flags and "A" not in flags,
        is_ack="A" in flags,
        is_rst="R" in flags,
        is_fin="F" in flags,
        is_auth_port=dport in {22, 445, 3389},
        is_admin_port=dport in {445, 3389},
    )


def test_scan_features_computed() -> None:
    engine = FeatureEngine(max_window_seconds=600)
    base = time.time()
    for port in range(1, 31):
        engine.ingest(make_obs(base + port * 0.01, dport=port))

    snapshot = engine.snapshot("source_ip", "192.168.56.50", 10)
    assert snapshot.event_count == 30
    assert snapshot.features["unique_dst_ports"] == 30
    assert snapshot.features["syn_packets"] == 30
    assert snapshot.features["syn_ratio"] == 1.0


def test_window_filtering_excludes_old_events() -> None:
    engine = FeatureEngine(max_window_seconds=600)
    engine.ingest(make_obs(time.time() - 300, dport=22))
    engine.ingest(make_obs(time.time(), dport=80))

    recent = engine.snapshot("source_ip", "192.168.56.50", 10)
    assert recent.event_count == 1


def test_window_ignores_far_future_timestamps() -> None:
    """A backwards clock jump must not inflate the window (flood false positives)."""
    engine = FeatureEngine(max_window_seconds=600)
    now = time.time()
    engine.ingest(make_obs(now, dport=22))
    engine.ingest(make_obs(now + 3600, dport=80))  # captured with a clock 1h ahead

    snapshot = engine.snapshot("source_ip", "192.168.56.50", 10, now=now)
    assert snapshot.event_count == 1
    assert snapshot.features["unique_dst_ports"] == 1.0


def test_process_entity_created_when_pid_present() -> None:
    engine = FeatureEngine()
    engine.ingest(make_obs(time.time(), pid=4242))
    assert "4242" in engine.keys("process")
    snapshot = engine.snapshot("process", "4242", 60)
    assert snapshot.event_count == 1


def test_beacon_interval_regularity() -> None:
    engine = FeatureEngine()
    base = time.time() - 45
    for index in range(10):
        engine.ingest(
            make_obs(
                base + index * 5.0,
                pid=99,
                dst="203.0.113.5",
                dport=443,
                sport=51000 + index,  # each connection gets its own source port
                flags="S",
                direction="outbound",  # a beacon is the process calling out
            )
        )

    snapshot = engine.snapshot("process", "99", 120)
    assert snapshot.features["connections"] == 10
    assert snapshot.features["interval_cv"] < 0.05
    assert snapshot.features["unique_dst_ips"] == 1


def test_irregular_traffic_has_higher_cv() -> None:
    engine = FeatureEngine()
    base = time.time() - 90
    offsets = [0, 1, 30, 31, 70, 89]
    for index, offset in enumerate(offsets):
        engine.ingest(
            make_obs(base + offset, pid=77, dst="203.0.113.9", dport=443, sport=52000 + index, flags="S")
        )
    snapshot = engine.snapshot("process", "77", 120)
    assert snapshot.features["interval_cv"] > 0.5
