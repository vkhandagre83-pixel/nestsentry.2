#!/usr/bin/env python
"""One-command setup for NetSentry on any Windows, Linux or macOS computer.

Usage:
    python install.py

What it does:
    1. creates a private virtual environment in .venv (one time),
    2. installs all Python dependencies into it,
    3. creates .env from .env.example when .env is missing,
    4. runs the environment check (doctor).

The script uses only the Python standard library, so it works with a plain
Python 3.10+ installation.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"
REQUIRED_MODULES = (
    "scapy",
    "psutil",
    "sqlalchemy",
    "fastapi",
    "uvicorn",
    "streamlit",
    "plotly",
    "pandas",
    "sklearn",
    "joblib",
    "httpx",
    "dotenv",
    "yaml",
)


def venv_python() -> Path:
    if os.name == "nt":
        return VENV / "Scripts" / "python.exe"
    return VENV / "bin" / "python"


def _run(cmd: list[str]) -> int:
    print(">", " ".join(str(part) for part in cmd), flush=True)
    return subprocess.call([str(part) for part in cmd], cwd=str(ROOT))


def ensure_venv() -> Path:
    """Create .venv when it does not exist yet. Return its python path."""
    py = venv_python()
    if py.exists():
        return py
    if sys.version_info < (3, 10):
        print("NetSentry needs Python 3.10 or newer.")
        print("This computer has:", sys.version.split()[0])
        raise SystemExit(1)
    print(f"Creating virtual environment: {VENV}")
    rc = _run([sys.executable, "-m", "venv", str(VENV)])
    if rc != 0 or not py.exists():
        print("Could not create the virtual environment.")
        raise SystemExit(rc or 1)
    return py


def _deps_ready(py: Path) -> bool:
    check = (
        "import " + ", ".join(REQUIRED_MODULES) + ", netsentry"
    )
    return subprocess.call([str(py), "-c", check], cwd=str(ROOT)) == 0


def ensure_deps(py: Path) -> None:
    """Install requirements + the package into the venv when something is missing."""
    if _deps_ready(py):
        return
    print("Installing dependencies (one time, may take a few minutes)...")
    _run([str(py), "-m", "pip", "install", "--upgrade", "pip"])
    rc = _run([str(py), "-m", "pip", "install", "-r", "requirements.txt"])
    if rc != 0:
        print("Dependency install failed. Check your internet connection and try again.")
        raise SystemExit(rc)
    rc = _run([str(py), "-m", "pip", "install", "-e", "."])
    if rc != 0:
        print("Package install failed.")
        raise SystemExit(rc)


def ensure_env_file() -> None:
    """Create .env from .env.example when it does not exist yet."""
    env = ROOT / ".env"
    example = ROOT / ".env.example"
    if not env.exists() and example.exists():
        shutil.copyfile(example, env)
        print("Created .env from .env.example")


def run_doctor(py: Path) -> int:
    return _run([str(py), str(ROOT / "run_netsentry.py"), "doctor"])


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    py = ensure_venv()
    ensure_deps(py)
    ensure_env_file()
    if "--no-doctor" in args:
        print("Setup done. Start NetSentry with:  python start.py")
        return 0
    rc = run_doctor(py)
    print()
    print("Setup done. Start NetSentry with:  python start.py")
    # doctor exits non-zero when a check fails (for example Npcap is missing).
    # Setup itself succeeded, so tell the user what to fix but keep going.
    if rc != 0:
        print("Some checks failed - see the list above before you start.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
