# NetSentry - common tasks (Git Bash / Linux / macOS)
# If make is not available on Windows, use the direct commands in the README.

PY ?= python
VENV := .venv
ifeq ($(OS),Windows_NT)
	VPY := $(VENV)/Scripts/python.exe
else
	VPY := $(VENV)/bin/python
endif

.PHONY: help setup venv install doctor init-db run start api dashboard replay evaluate test lint sync watch clean

help:
	@echo "make setup      - one-command setup for any computer (install.py)"
	@echo "make start      - runtime + API + dashboard in one command"
	@echo "make venv       - create the virtual environment"
	@echo "make install    - dependencies + editable install"
	@echo "make doctor     - environment / Npcap / interface check"
	@echo "make init-db    - create the database schema"
	@echo "make run        - capture + detection + API start"
	@echo "make api        - REST API only"
	@echo "make dashboard  - Streamlit dashboard"
	@echo "make replay     - pcap replay (make replay FILE=x.pcap)"
	@echo "make evaluate   - acceptance report (labelled pcaps, Phase 4)"
	@echo "make test       - pytest"
	@echo "make lint       - ruff"
	@echo "make sync       - commit + push (make sync M=\"message\")"
	@echo "make watch      - auto commit + push on every change"
	@echo "make clean      - remove runtime artefacts"

setup:
	$(PY) install.py

start:
	$(VPY) start.py

venv:
	$(PY) -m venv $(VENV)

install: venv
	$(VPY) -m pip install --upgrade pip
	$(VPY) -m pip install -r requirements.txt
	$(VPY) -m pip install -e .

doctor:
	$(VPY) run_netsentry.py doctor

init-db:
	$(VPY) run_netsentry.py init-db

run:
	$(VPY) run_netsentry.py run

api:
	$(VPY) run_netsentry.py api

dashboard:
	$(VPY) -m streamlit run src/netsentry/dashboard/app.py

replay:
	$(VPY) run_netsentry.py replay --pcap "$(FILE)"

evaluate:
	$(VPY) run_netsentry.py evaluate --limit 1 --out data/evaluation/acceptance_report.md

test:
	$(VPY) -m pytest

lint:
	$(VPY) -m ruff check src tests

sync:
	@bash sync.sh "$(M)"

watch:
	$(VPY) autopush.py

clean:
	rm -rf .pytest_cache .ruff_cache
	find . -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
