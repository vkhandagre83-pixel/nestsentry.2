#!/usr/bin/env python
"""Start NetSentry (capture + detection + API + dashboard) with one command.

Usage:
    python start.py                 # runtime + API + dashboard
    python start.py --no-dashboard  # runtime + API only
    python start.py --no-api        # runtime without the REST API

Works on Windows, Linux and macOS:
    * first run installs the dependencies automatically (see install.py),
    * on Windows, when Npcap needs Administrator rights, Windows asks for
      approval once and NetSentry restarts elevated,
    * the dashboard runs on http://127.0.0.1:8501 and the API on
      http://127.0.0.1:8000/docs.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from install import ensure_deps, ensure_env_file, ensure_venv  # noqa: E402

DASHBOARD_FILE = ROOT / "src" / "netsentry" / "dashboard" / "app.py"


def _is_admin() -> bool:
    if os.name != "nt":
        return hasattr(os, "geteuid") and os.geteuid() == 0
    try:
        import ctypes

        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _needs_windows_elevation() -> bool:
    """True when Npcap is AdminOnly=1 and this process is not elevated."""
    if os.name != "nt" or _is_admin():
        return False
    try:
        from netsentry.capture.sniffer import npcap_admin_only

        return bool(npcap_admin_only())
    except Exception:
        return False


def _relaunch_elevated(argv: list[str]) -> bool:
    """Restart this script through the Windows UAC prompt."""
    try:
        import ctypes

        script = Path(__file__).resolve()
        # lpFile is the interpreter; the parameters are only "script + args".
        params = subprocess.list2cmdline([str(script), *argv])
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", str(Path(sys.executable).resolve()), params, str(ROOT), 1
        )
        return int(rc) > 32
    except Exception as exc:
        print("Could not ask for Administrator rights:", exc)
        return False


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)

    # 1. Make sure the .venv exists, has the packages and .env is present.
    py = ensure_venv()
    ensure_deps(py)
    ensure_env_file()

    # 2. Continue inside the .venv interpreter (it has all packages).
    if os.path.normcase(str(Path(sys.executable).resolve())) != os.path.normcase(
        str(py.resolve())
    ):
        return subprocess.call([str(py), str(Path(__file__).resolve()), *args], cwd=str(ROOT))

    # 3. On Windows with Npcap AdminOnly=1, ask for Administrator rights once.
    if "--no-elevate" not in args and _needs_windows_elevation():
        print(
            "Npcap needs Administrator rights for live capture.\n"
            "Windows will ask for approval and restart NetSentry elevated."
        )
        if _relaunch_elevated(args):
            return 0
        print("Elevation was refused. NetSentry continues without live capture.")

    start_dashboard = "--no-dashboard" not in args
    run_args = [a for a in args if a != "--no-dashboard"]

    api_port = os.environ.get("NETSENTRY_API_PORT", "8000")
    dash_port = os.environ.get("NETSENTRY_DASHBOARD_PORT", "8501")

    procs: list[subprocess.Popen] = []
    try:
        # 4. Runtime: capture + detection + API (runs in the foreground).
        env = os.environ.copy()
        env.setdefault("NETSENTRY_API_BASE_URL", f"http://127.0.0.1:{api_port}")
        runtime = subprocess.Popen(
            [sys.executable, str(ROOT / "run_netsentry.py"), "run", *run_args],
            cwd=str(ROOT),
            env=env,
        )
        procs.append(runtime)

        # 5. Dashboard in a second process.
        if start_dashboard:
            dash_env = env.copy()
            dash_env["NETSENTRY_API_BASE_URL"] = f"http://127.0.0.1:{api_port}"
            dashboard = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "streamlit",
                    "run",
                    str(DASHBOARD_FILE),
                    "--server.address",
                    "127.0.0.1",
                    "--server.port",
                    dash_port,
                    "--server.headless",
                    "true",
                ],
                cwd=str(ROOT),
                env=dash_env,
            )
            procs.append(dashboard)
            print(f"\n  API + docs : http://127.0.0.1:{api_port}/docs")
            print(f"  Dashboard  : http://127.0.0.1:{dash_port}\n  Press Ctrl+C to stop.\n")

        return runtime.wait()
    except KeyboardInterrupt:
        print("\nStopping NetSentry...")
        return 0
    finally:
        for proc in procs:
            if proc.poll() is None:
                proc.terminate()
        for proc in procs:
            try:
                proc.wait(timeout=10)
            except Exception:
                proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
