"""Live capture (Scapy + Npcap/libpcap) and offline pcap replay."""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from ..logging_setup import get_logger
from ..utils import now_ts

log = get_logger("capture.sniffer")


@dataclass(slots=True)
class InterfaceInfo:
    name: str
    description: str
    ips: list[str]
    mac: str
    guid: str = ""
    is_loopback: bool = False
    # Npcap device path (\\Device\\NPF_{GUID}) - the only name `pcap_open_live`
    # accepts on Windows. The friendly name ("Ethernet") fails with error 232.
    network_name: str = ""

    def label(self) -> str:
        ips = ", ".join(self.ips) if self.ips else "no-ip"
        return f"{self.name} [{ips}]"

    def device(self) -> str:
        """Name to pass to libpcap/Npcap."""
        return self.network_name or self.name


# Npcap returns "Error opening adapter: The pipe is being closed. (232)" when
# the driver is set to AdminOnly=1 and the caller is not an Administrator.


def npcap_admin_only() -> bool | None:
    """Read Npcap's AdminOnly flag from the registry (None = cannot read)."""
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return None
    for path in (r"SOFTWARE\WOW6432Node\Npcap", r"SOFTWARE\Npcap"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                value, _ = winreg.QueryValueEx(key, "AdminOnly")
                return bool(value)
        except OSError:
            continue
    return None


def is_admin_blocked(message: str) -> bool:
    """True when the pcap error means the caller needs Administrator rights."""
    text = (message or "").lower()
    return str(232) in text or "pipe is being closed" in text


def list_interfaces() -> list[InterfaceInfo]:
    """Capture interfaces available through Scapy."""
    from scapy.all import conf

    result: list[InterfaceInfo] = []
    try:
        for iface in conf.ifaces.values():
            result.append(
                InterfaceInfo(
                    name=str(getattr(iface, "name", "") or ""),
                    description=str(getattr(iface, "description", "") or ""),
                    ips=_iface_addresses(iface),
                    mac=str(getattr(iface, "mac", "") or ""),
                    guid=str(getattr(iface, "guid", "") or ""),
                    is_loopback="loopback" in str(getattr(iface, "name", "")).lower(),
                    network_name=str(getattr(iface, "network_name", "") or ""),
                )
            )
    except Exception as exc:  # pragma: no cover
        log.warning("error while listing interfaces: %s", exc)
    return result


def _iface_addresses(iface) -> list[str]:
    """Scapy 2.6 -> dict{ip: netmask}; scapy 2.8 -> defaultdict{family: [ips]}."""
    addresses: list[str] = []
    raw = getattr(iface, "ips", None)

    if isinstance(raw, dict):
        for value in raw.values():
            if isinstance(value, (list, tuple, set)):
                addresses.extend(str(item) for item in value)
            elif value:
                addresses.append(str(value))
    elif raw:
        addresses.extend(str(item) for item in raw)

    primary = str(getattr(iface, "ip", "") or "")
    if primary:
        addresses.append(primary)

    cleaned: list[str] = []
    for address in addresses:
        address = address.split("/")[0].split("%")[0].strip()
        if address and address not in cleaned:
            cleaned.append(address)
    return cleaned


# Adapter name markers for software/virtual adapters. They are skipped when
# NetSentry picks the main adapter on a normal laptop or desktop.
_VIRTUAL_ADAPTER_MARKERS = (
    "loopback",
    "vethernet",
    "hyper-v",
    "virtualbox",
    "vmware",
    "docker",
    "veth",
    "virbr",
    "br-",
    "bluetooth",
    "tailscale",
    "zerotier",
    "teredo",
    "isatap",
    "pseudo",
    "tunnel",
    "npcap loopback",
    "wapd",
)


def _is_virtual(iface: InterfaceInfo) -> bool:
    text = f"{iface.name} {iface.description}".lower()
    return any(marker in text for marker in _VIRTUAL_ADAPTER_MARKERS)


def _usable_ipv4(iface: InterfaceInfo) -> bool:
    """True when the adapter has a real IPv4 address (not link-local/loopback)."""
    for ip in iface.ips:
        if ":" in ip or ip.startswith("127.") or ip.startswith("169.254."):
            continue
        return True
    return False


def _default_route_ip() -> str:
    """Local IP of the adapter that carries the default route ("" when unknown)."""
    try:
        import logging as _logging

        from scapy.all import conf

        # Scapy logs a warning when no default route exists (for example in a
        # non-elevated Windows shell where Npcap hides every real adapter).
        scapy_log = _logging.getLogger("scapy.runtime")
        previous_level = scapy_log.level
        scapy_log.setLevel(_logging.ERROR)
        try:
            _iface, src, _gateway = conf.route.route("0.0.0.0")
        finally:
            scapy_log.setLevel(previous_level)
        src = str(src or "").strip()
        if not src or src in {"0.0.0.0", "::"}:
            return ""
        return src
    except Exception:  # pragma: no cover - platform/route table specific
        return ""


def resolve_interface(capture_settings: Any) -> InterfaceInfo | None:
    """Pick the capture adapter. Works on the lab host and on any laptop.

    Order: explicit name -> ip_hint (lab only) -> fallback names -> adapter with
    the default route -> first real (non-virtual) adapter with an IPv4 address
    -> first non-loopback adapter with an IP -> first non-loopback adapter.
    """
    interfaces = list_interfaces()
    if not interfaces:
        return None

    wanted = (capture_settings.interface or "auto").strip()
    hint = (capture_settings.ip_hint or "").strip()

    if wanted.lower() != "auto":
        for iface in interfaces:
            candidates = {
                iface.name.lower(),
                iface.guid.lower(),
                iface.network_name.lower(),
            }
            if wanted.lower() in candidates or wanted.lower() in iface.name.lower():
                return iface

    if hint:
        for iface in interfaces:
            if hint in iface.ips:
                return iface

    for name in capture_settings.fallback_interface_names or []:
        for iface in interfaces:
            if iface.name.lower() == str(name).lower():
                return iface

    # Any laptop/desktop: the adapter that carries the default route is the
    # one with the real network traffic.
    default_ip = _default_route_ip()
    if default_ip:
        for iface in interfaces:
            if default_ip in iface.ips:
                return iface

    # Then the first real adapter with an IPv4 address (skip loopback, VPN,
    # Hyper-V, Docker, VirtualBox and other virtual adapters).
    for iface in interfaces:
        if not iface.is_loopback and not _is_virtual(iface) and _usable_ipv4(iface):
            return iface

    # Then any non-loopback adapter with an IP.
    for iface in interfaces:
        if iface.ips and not iface.is_loopback:
            return iface

    # Then any non-loopback adapter (even without an IP).
    for iface in interfaces:
        if not iface.is_loopback:
            return iface

    only_loopback = all(iface.is_loopback for iface in interfaces)
    if only_loopback:
        log.warning(
            "Only the loopback adapter is visible to libpcap. On Windows this usually "
            "means Npcap is set to AdminOnly=1 and this shell is not elevated, so real "
            "adapters stay hidden. Start the terminal as Administrator to capture."
        )
    return interfaces[0]


def _open_capture_socket(iface_name: str, cfg: Any) -> Any | None:
    """Npcap/libpcap socket with configured snaplen + kernel ring buffer.

    Scapy's default `L2pcapListenSocket` always opens with `snaplen=MTU` and offers no
    way to enlarge the capture buffer. So on fast bursts (100+ Mbit/s) the kernel
    ring overflowed and packets were silently dropped - byte-threshold rules
    (`NS-EXFIL-*`) then never fired, while packet-count rules (`NS-DOS-001`) did.

    Here we open the handle ourselves, apply the configured snaplen and enlarge the
    ring buffer on Windows via `pcap_setbuff`. On failure we return `None` so the
    caller falls back to Scapy's default path.
    """
    try:
        import scapy.all  # noqa: F401  # registers conf.l2types (Ether etc.)
        from scapy.arch.libpcap import L2pcapListenSocket, _L2libpcapSocket, open_pcap
        from scapy.data import ETH_P_ALL
    except Exception as exc:  # pragma: no cover - platform specific
        log.warning("libpcap scapy support not available (%s); falling back to default sniff", exc)
        return None

    snaplen = int(getattr(cfg, "snaplen", 0) or 0) or 262144
    buffer_size = int(getattr(cfg, "buffer_size", 0) or 0)
    promisc = bool(getattr(cfg, "promiscuous", True))
    bpf = str(getattr(cfg, "bpf_filter", "") or "") or None

    fd = open_pcap(device=iface_name, snaplen=snaplen, promisc=promisc, to_ms=100)

    applied: int | None = None
    if buffer_size > 0:
        try:
            from scapy.libs.winpcapy import pcap_setbuff

            if pcap_setbuff(fd.pcap, buffer_size) == 0:
                applied = buffer_size
            else:
                log.warning(
                    "pcap_setbuff(%d bytes) failed - running on the OS default buffer",
                    buffer_size,
                )
        except Exception as exc:  # non-Windows libpcap or an older Npcap
            log.debug("pcap_setbuff not available (%s)", exc)

    class _LabListenSocket(L2pcapListenSocket):
        def __init__(self, pcap_fd, name: str, bpf_filter: str | None) -> None:
            self.type = ETH_P_ALL
            self.outs = None
            self.iface = name
            self.promisc = promisc
            self.monitor = None
            _L2libpcapSocket.__init__(self, pcap_fd)
            if bpf_filter:
                self.pcap_fd.setfilter(bpf_filter)

    sock = _LabListenSocket(fd, iface_name, bpf)
    log.info(
        "Capture socket ready: iface=%s snaplen=%d buffer=%s",
        iface_name,
        snaplen,
        f"{applied // (1024 * 1024)} MiB" if applied else "OS default",
    )
    return sock


class Sniffer:
    """Blocking capture loop; the caller runs it in a thread."""

    def __init__(
        self,
        capture_settings: Any,
        on_packet: Callable[[Any, str], None],
        health: Any,
        iface: InterfaceInfo | None = None,
    ) -> None:
        self.cfg = capture_settings
        self.on_packet = on_packet
        self.health = health
        self.iface = iface or resolve_interface(capture_settings)
        self._stop = threading.Event()
        self._packet_count = 0

        if self.iface:
            health.interface = self.iface.label()

    # ------------------------------------------------------------------- run --
    def run(self) -> None:
        from scapy.all import sniff

        if self.iface is None:
            self.health.record_error("no capture interface found")
            log.error("No capture interface found. Run 'python run_netsentry.py doctor'.")
            return

        device = self.iface.device()
        log.info(
            "Live capture started: %s | device=%s | filter=%s | snaplen=%s | buffer=%s",
            self.iface.label(),
            device,
            self.cfg.bpf_filter,
            getattr(self.cfg, "snaplen", None),
            getattr(self.cfg, "buffer_size", None),
        )

        max_failures = max(1, int(getattr(self.cfg, "max_capture_retries", 5) or 5))
        failures = 0
        backoff = 1.0
        last_error = ""
        while not self._stop.is_set():
            sock = None
            try:
                try:
                    sock = _open_capture_socket(device, self.cfg)
                except Exception as exc:
                    log.warning("Custom capture socket failed (%s) - using Scapy default", exc)
                    sock = None

                if sock is not None:
                    sniff(
                        opened_socket=sock,
                        prn=self._handle,
                        store=False,
                        stop_filter=lambda _pkt: self._stop.is_set(),
                    )
                else:
                    sniff(
                        iface=device,
                        filter=self.cfg.bpf_filter or None,
                        prn=self._handle,
                        store=False,
                        promisc=self.cfg.promiscuous,
                        stop_filter=lambda _pkt: self._stop.is_set(),
                    )
                backoff = 1.0
                failures = 0
            except PermissionError as exc:
                self.health.record_error(f"permission denied: {exc}")
                log.error(
                    "Capture permission denied. Is Npcap installed? Run the terminal "
                    "as Administrator. (%s)",
                    exc,
                )
                return
            except OSError as exc:
                failures += 1
                last_error = str(exc)
                self.health.record_error(last_error)
                if is_admin_blocked(last_error):
                    # Retrying cannot help: the process needs Administrator rights.
                    self.health.record_error(
                        "Npcap AdminOnly=1 - capture needs an Administrator shell"
                    )
                    log.error(
                        "Capture needs Administrator rights. Npcap is set to AdminOnly=1, so "
                        "libpcap shows only the loopback adapter to a normal user and every "
                        "open fails with error 232. Start the terminal as Administrator and "
                        "run again. The API, dashboard, replay and evaluate commands still "
                        "work without it."
                    )
                    return
                log.error("Capture OSError: %s", last_error)
            except Exception as exc:  # pragma: no cover
                failures += 1
                last_error = str(exc)
                self.health.record_error(last_error)
                log.exception("Capture loop error: %s", exc)
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:  # pragma: no cover
                        pass

            if self._stop.is_set():
                break
            if failures >= max_failures:
                log.error(
                    "Capture stopped after %d failed attempts on %s (last error: %s). "
                    "Run 'python run_netsentry.py doctor' and check config/capture.yaml.",
                    failures,
                    device,
                    last_error,
                )
                return
            log.warning("Capture loop stopped, retrying in %.0fs", backoff)
            time.sleep(backoff)
            backoff = min(backoff * 2, 30.0)

    def _handle(self, packet: Any) -> None:
        self._packet_count += 1
        iface_name = self.iface.name if self.iface else ""
        try:
            self.on_packet(packet, iface_name)
        except Exception as exc:  # pragma: no cover
            self.health.record_error(str(exc))

    def stop(self) -> None:
        self._stop.set()

    # ---------------------------------------------------------------- replay --
    def run_replay(self, pcap_path: str | Path, parser: Any) -> int:
        """Offline pcap replay. speed: 0=fast, 1.0=real-time, 4.0=4x."""
        from scapy.utils import PcapReader

        path = Path(pcap_path)
        if not path.exists():
            raise FileNotFoundError(f"pcap not found: {path}")

        speed = float(self.cfg.replay_speed or 0.0)
        log.info("Replay started: %s (speed=%s)", path, "as-fast" if speed <= 0 else f"{speed}x")

        processed = 0
        prev_ts: float | None = None
        offset: float | None = None
        retime = bool(getattr(self.cfg, "replay_retime", True))

        with PcapReader(str(path)) as reader:
            for packet in reader:
                if self._stop.is_set():
                    break
                ts = float(getattr(packet, "time", now_ts()))
                if speed > 0 and prev_ts is not None:
                    delay = max(0.0, (ts - prev_ts) / speed)
                    if delay:
                        time.sleep(min(delay, 5.0))
                prev_ts = ts

                record = parser.parse(packet, iface_name=str(path.name))
                if record is None:
                    continue

                # Shift old pcap timestamps to now, otherwise the rolling
                # feature windows (10s/30s/60s) stay empty and no rule
                # fires. Relative spacing is preserved exactly.
                if retime:
                    if offset is None:
                        offset = now_ts() - record.ts
                    record.ts += offset

                self._packet_count += 1
                self.on_packet(record, str(path.name))
                processed += 1
        log.info("Replay complete: %d packets", processed)
        return processed

    @property
    def packet_count(self) -> int:
        return self._packet_count
