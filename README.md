# NetSentry

[![ci](https://github.com/vkhandagre83-pixel/NetSentry/actions/workflows/ci.yml/badge.svg)](https://github.com/vkhandagre83-pixel/NetSentry/actions/workflows/ci.yml)
[![Python 3.11 | 3.13](https://img.shields.io/badge/python-3.11%20%7C%203.13-3776AB?logo=python&logoColor=white)](pyproject.toml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Prevention: monitor-only (default)](https://img.shields.io/badge/prevention-monitor--only%20(default)-2f6f4f)](config/prevention_policy.yaml)

Local, single-host network security lab: **real packet capture → process correlation →
detection → alerts → API → dashboard**, plus forecasting and audited prevention.

Designed so that a real attacker VM (Kali) on the same lab network can be used to
validate every detection with real traffic, not mocks.

> **Current status: Phase 1 verified, Phase 2 (forecasting) trained, Phase 3 (prevention)
> built, Phase 4 (acceptance evaluation) shipped, and the detection rules measured against
> real attacks from a Kali VM (section 3).** Prevention default `monitor-only` +
> `dry_run: true`: even after approval only the plan is recorded and nothing is applied to
> the system. Real blocking requires enabling both the mode and `dry_run` (section 2b).
> `run_netsentry.py evaluate` replays labelled pcaps through the real pipeline and reports
> TP/FN/FP, latency and attribution with a PASS/FAIL verdict (section 2d).

---

## Dashboard

These screenshots come from a real local run of the current dashboard: a dark theme with KPI
cards, panel charts, severity cards and status chips. The run was `monitor-only` (nothing was
blocked), capture was live on the host-only adapter and the flows/alerts came from previous
lab replays. The frames contain only lab IPs (`192.168.56.x`, link-local IPv6) and
documentation IPs - no API token, hostname or payload.

All eight pages share this theme: KPI cards, panels and tables instead of raw dataframe or
JSON walls, so Flow explorer, Forecasts, Processes, Live events and Response actions read as
one product rather than a debug console.

| Live overview | Alerts |
|---|---|
| [![Live overview: flows, severity split, top talkers and triggered rules](docs/images/overview.png)](docs/images/overview.png) | [![Alerts: expanded high-severity alert with risk breakdown and evidence](docs/images/alerts.png)](docs/images/alerts.png) |

[![Response actions: pending approval queue, manual proposal form and the audit trail](docs/images/actions.png)](docs/images/actions.png)

| Flow explorer | Forecasts |
|---|---|
| [![Flow explorer: window filter, volume KPIs, volume per bucket, top sources and the protocol mix](docs/images/flows.png)](docs/images/flows.png) | [![Forecasts: risk KPIs plus the active and watchlist tables with probability, cutoff, signals and priority](docs/images/forecasts.png)](docs/images/forecasts.png) |

| Processes | Live events |
|---|---|
| [![Processes: snapshot KPIs, every process and the network-active ones](docs/images/processes.png)](docs/images/processes.png) | [![Live events: filters, result KPIs and the newest flows with CSV export](docs/images/live_events.png)](docs/images/live_events.png) |

Evidence for the verification claims below is checked in under [`docs/evidence/`](docs/evidence/README.md) as sanitized copies of the real run records (`logs/` itself stays gitignored).

---

## 1. What actually works right now

| Capability | Status | Where |
|---|---|---|
| Live capture (Scapy + Npcap), BPF filter | ✅ verified | `src/netsentry/capture/sniffer.py` |
| Packet parsing: IP/TCP/UDP/ICMP, DNS qname, HTTP Host, TLS SNI | ✅ verified | `capture/packet_parser.py` |
| Bidirectional flow aggregation, bytes in/out, idle expiry | ✅ verified | `capture/flow_aggregator.py` |
| Packet → process correlation via socket table | ✅ partial (non-admin limits) | `correlation/correlation_engine.py` |
| Rolling feature engine (scan, DNS, beacon, volume features) | ✅ verified | `features/` |
| YAML rule engine with cooldowns + scoring | ✅ verified | `detection/rule_engine.py` |
| Self-calibrating Isolation Forest anomaly scoring | ✅ verified | `detection/anomaly_detector.py` |
| Risk fusion + severity bands + explainable evidence | ✅ verified | `risk/`, `detection/evidence_builder.py` |
| SQLite persistence (flows, alerts, host samples, health) | ✅ verified | `storage/`, `database.py` |
| REST API (FastAPI) | ✅ verified | `api/` |
| Dashboard (Streamlit, 8 pages) | ✅ pages verified in a real browser | `dashboard/` |
| pcap replay | ✅ verified | `run_netsentry.py replay` |
| Labelled attack generator (pcap + ground truth) | ✅ verified | `attack_generator/` |
| Dataset builder from real feature pipeline | ✅ verified | `training/build_sequences.py` |
| Model A next-event / Model B horizon risk | ✅ trained | `training/train_*.py` → `models/*.joblib` |
| Threshold calibration + priority ranking | ✅ verified | `training/calibrate_thresholds.py`, `forecasting/` |
| Forecast served live + risk fusion (forecast term) | ✅ verified | `forecasting/forecast_service.py` |
| Prevention: decision engine, approval queue, executor, rollback, audit | ✅ built (dry-run default) | `prevention/`, `storage/action_repository.py` |
| Real Windows prevention: firewall block + QoS rate limit | ✅ verified on this host (scoped, rolled back) | `prevention/executor.py`, `tools_verify_prevention.py` |
| Process-entity rules `NS-EXFIL-001` / `NS-C2-001` | ✅ verified with real captured packets | `tools_verify_process_rules_live.py` |
| Cross-host attacks from the Kali VM | ✅ 10 rules fired, 0.3-15 s to alert | `docs/evidence/kali_verification.json` |
| UDP process attribution (Windows UDP table has no remote address) | ✅ verified with captured UDP packets | `correlation/correlation_engine.py`, `tests/test_socket_attribution.py` |
| Acceptance evaluation: TP/FN/FP, latency, attribution, PASS/FAIL report | ✅ measured on labelled replays | `evaluation/`, `run_netsentry.py evaluate` |

---

## 2. Quick start (any Windows, Linux or macOS computer)

### 2a. One-command start

You need only **Python 3.10 or newer** (and the capture driver below).

```bash
python install.py     # creates .venv, installs packages, creates .env, runs doctor
python start.py       # starts capture + detection + API + dashboard
```

`start.py` opens the dashboard for you and asks for Administrator rights
(Windows) when live capture needs them. Stop it with `Ctrl+C`.

* API + interactive docs → <http://127.0.0.1:8000/docs>
* Dashboard → <http://127.0.0.1:8501>

| System | Capture driver | Note |
|---|---|---|
| Windows | **Npcap** (install with "Install Npcap in WinPcap API-compatible Mode") | If Npcap uses `AdminOnly=1`, NetSentry asks for Administrator rights through the Windows prompt |
| Linux | `libpcap` (`sudo apt install libpcap0.8`) | Start with `sudo python start.py` for process attribution |
| macOS | `libpcap` (already installed) | Start with `sudo python start.py` for process attribution |

**Adapter selection is automatic.** NetSentry picks the adapter that carries the
default route (the real network) and skips loopback, Hyper-V/vEthernet, Docker,
VirtualBox, VPN and Bluetooth adapters. The lab IP `192.168.56.1` in
`config/capture.yaml` is only a hint and is ignored on a computer that does not
have it. To force one adapter, set `interface` in `config/capture.yaml` or
`NETSENTRY_INTERFACE=<name>` (see `python run_netsentry.py interfaces`).

### 2b. Manual steps (the same thing, one by one)

```bash
python install.py                 # or: make install
.venv/bin/python start.py         # Linux/macOS   (Windows: .venv/Scripts/python start.py)
```

Or start the two parts separately:

```bash
# runtime: capture + detection + API (Windows: .venv/Scripts/python.exe)
.venv/bin/python run_netsentry.py doctor
.venv/bin/python run_netsentry.py interfaces      # see which adapters are available
.venv/bin/python run_netsentry.py run

# second terminal: dashboard
.venv/bin/python -m streamlit run src/netsentry/dashboard/app.py
```

Other commands:

```bash
.venv/bin/python run_netsentry.py rules              # loaded rules
.venv/bin/python run_netsentry.py init-db            # schema only
.venv/bin/python run_netsentry.py api                # API only (DB read)
.venv/bin/python run_netsentry.py replay --pcap data/attack_runs/kali_sim_scan.pcap
.venv/bin/python -m pytest                           # 115 tests
.venv/bin/python -m ruff check src tests             # lint (dev extras)
```

On Windows use `.venv/Scripts/python.exe` instead of `.venv/bin/python`.
On a fresh clone the trained models (`models/*.joblib`, gitignored) are absent;
the runtime still runs (rules + anomaly model train at runtime). To enable the
forecast models, run the training steps in section 2c/2d.

Replay shifts old pcap timestamps **to the present** (`capture.yaml → replay.retime: true`),
otherwise the 10s/30s/60s detection windows stay empty and no alert is raised.
Relative spacing is preserved, so features such as the beacon interval still come out right.

---

## 2b. Prevention: approval queue, execution, rollback (Phase 3)

Prevention is **off** by default — the `mode` and `dry_run` keys in
`config/prevention_policy.yaml` gate it:

```bash
# monitor-only (default): detect + alert only
.venv/Scripts/python run_netsentry.py run

# soft-prevention: reversible actions (rate limit, DNS block, process suspend)
NETSENTRY_MODE=soft-prevention .venv/Scripts/python run_netsentry.py run

# hard-containment: disruptive actions (firewall block, terminate) - needs approval
NETSENTRY_MODE=hard-containment .venv/Scripts/python run_netsentry.py run
```

> **Dashboard counters:** `run_netsentry.py api` serves the DB only, so Packets/Flows stay
> 0 there by design — the live counters live in the capture runtime. Run
> `python run_netsentry.py run` (API included) when you want live numbers in the dashboard.

Flow: forecast tick (or the dashboard's manual form) → **proposal** (`pending_approval`) →
approve/reject → execute/simulate → auto-rollback on TTL, or a manual rollback.
Each row in the `actions` table keeps the plan, inverse commands, command output and the
decision rationale, so the audit trail is complete. With `dry_run: true` (default), approval
saves **planned** commands only.

Approve/reject/rollback are **atomic**: every transition is a DB compare-and-swap
(`UPDATE ... WHERE state IN (...)`) and the claim happens *before* execution
(`executing`, `rolling_back`). With a double click, a retry or two parallel requests only one
wins and the second receives `409 invalid_state` - the same action never executes twice.

If the process crashes after the claim, the row stays stuck in `executing` / `rolling_back`.
Timeout recovery covers this: claims older than `defaults.stale_claim_seconds` (default 180s)
resolve to `failed` (executing) or `rollback_failed` (rolling_back), and
`result.stale_recovery` keeps the previous state plus the claim time. Recovery never assumes
success - whether the action was applied is for the operator to verify manually.
Recovery runs on every prevention-loop tick (30s) and on every approve/reject/rollback
request, so a row does not stay stuck in API-only mode either.

| action | Windows | Undo |
|---|---|---|
| `rate_limit` | PowerShell `New-NetQosPolicy` (1 Mbps throttle) | `Remove-NetQosPolicy` |
| `dns_block` | `netsh advfirewall` port 53 block | `netsh ... delete rule` |
| `firewall_block_ip` | `netsh advfirewall` in+out block | `netsh ... delete rule` |
| `process_suspend` | psutil suspend | psutil resume |
| `process_terminate` | psutil terminate | ❌ irreversible (rollback refuse) |

On Linux, `iptables` is used (block + hashlimit). `host_isolate` is deliberately not
scripted: on the wrong profile the sensor can lock itself out. The config states that truth -
`actions.host_isolate` sets `executor: manual` and `reversible: false`, so the dashboard
policy table shows it as manual, approval returns state `unsupported`, and the operator
follows the manual runbook.

Safety rails: no action is applied to loopback / multicast / the sensor's own IP or to
allowlisted processes (`lsass.exe`, `services.exe`, …); the hourly cap
(`max_actions_per_hour`) and duplicate cooldown are enforced; no action runs without
approval.

## 2c. Train the forecasting models (Phase 2)

Forecasting needs labelled data. The generator creates realistic lab captures **offline**
(no packets on the wire) with ground-truth timelines:

```bash
# 1. generate labelled pcaps (12 variants per scenario)
.venv/Scripts/python run_attack_generator.py generate

# 2. build the training dataset through the real feature pipeline
.venv/Scripts/python -m training.build_sequences

# 3. train both models (run-level, scenario-stratified split)
.venv/Scripts/python -m training.train_horizon_risk_models
.venv/Scripts/python -m training.train_next_event_model

# 4. calibrate probability cutoffs -> models/thresholds.json (auto-loaded by the service)
.venv/Scripts/python -m training.calibrate_thresholds

# 5. holdout metrics on unseen runs
.venv/Scripts/python -m training.evaluate_models
```

After training, `run` starts a forecast thread (every 20 s) and the **Forecasts** page
shows primary risk, active list and watchlist. Alerts whose rule tags map to an active
forecast get the forecast term in the risk formula
(`0.40·rule + 0.30·anomaly + 0.30·forecast`), otherwise the documented detection-only
path is used.

> `privilege_escalation` has no scenario yet, so it stays untrained and is reported as
> `skipped` instead of being faked.

### Measured results (generated lab traffic — 84 runs, 11,508 windows)

Split by **run**, scenario-stratified: 56 train / 14 validation / 14 holdout runs
(1,834 holdout windows). These numbers come from `models/evaluation_report.json`.

| Model | Holdout metric |
|---|---|
| Model A next event | top-1 **0.958**, top-3 **1.000** (5 coarse classes: dns_query, tcp_syn, tcp_ack, tcp_data, udp_datagram) |
| Model B `port_scanning` (cut 0.60) | P 1.000 · R 1.000 · F1 1.000 · FPR 0.000 |
| Model B `c2_beaconing` (cut 0.70) | P 1.000 · R 0.996 · F1 0.998 · FPR 0.000 |
| Model B `dns_tunneling` (cut 0.70) | P 1.000 · R 1.000 · F1 1.000 · FPR 0.000 |
| Model B `lateral_movement` (cut 0.70) | P 1.000 · R 1.000 · F1 1.000 · FPR 0.000 |
| Model B `credential_stuffing` (cut 0.70) | P 1.000 · R 1.000 · F1 1.000 · FPR 0.000 |
| Model B `data_exfiltration` (cut 0.75) | P 1.000 · R 1.000 · F1 1.000 · FPR 0.000 |

> **Honest caveat:** these numbers are on *generated* traffic, not on real Kali. They only
> prove that the pipeline learns and serves — not that detection works in the real world.
> Run an attack from Kali, re-run `evaluate_models` and report both numbers separately.
> (The rules themselves are now measured on real Kali traffic - section 3.)
>
> The calibrated cutoffs in `models/thresholds.json` **never drop below the configured
> `min_probability`** (design floor), otherwise lab separability would flood real traffic
> with alerts.
>
> The scenario generators apply intensity jitter (ports/pps/size ±). Without jitter the model
> memorised one exact intensity and its confidence dropped on a new scan
> (0.62 vs 0.39 observed).
>
> Seeds come from `run_seed()` (crc32-based), so dataset builds and evaluations are
> reproducible — `hash()` was used before and changed on every process.

## 2d. Acceptance evaluation (Phase 4)

`evaluate` replays labelled pcaps through the **real pipeline** (parse → correlation →
features → YAML rules + Isolation Forest → risk), writes alerts into a fresh temp SQLite DB,
and then derives TP/FN/FP, latency and entity attribution from the ground truth in
`config/evaluation.yaml` to produce the acceptance verdict:

```bash
# labelled runs (data/attack_runs/*.meta.json), ek variant per scenario
.venv/Scripts/python run_netsentry.py evaluate --limit 1 --out data/evaluation/acceptance_report.md

# replay at the original rate (faithful for window-based volume rules, slow)
.venv/Scripts/python run_netsentry.py evaluate --scenario normal --limit 1 --speed 1.0

# evaluate your own Kali capture
.venv/Scripts/python run_netsentry.py evaluate --pcap data/kali_scan.pcap --label port_scan
```

`--out` writes a Markdown report plus a matching `.json` (same numbers, machine-readable).
Exit code `0` = all acceptance checks pass, `1` = fail. The checks come from
`config/evaluation.yaml` (TP rate, benign high alerts, benign low/medium budget, median latency,
entity accuracy).

Measured on this machine (7 runs, `--limit 1`, as-fast replay):

| Scenario | Outcome | Fired | Latency |
|---|---|---|---|
| `port_scan` | TP | `NS-RECON-001` | 1.03s |
| `credential_stuffing` | TP | `NS-RECON-004` (+ anomaly) | 1.02s |
| `dns_tunneling` | TP | `NS-DNS-001`, `NS-DNS-002` | 1.00s |
| `data_exfiltration` | TP (partial) | `NS-EXFIL-002` (the process rule needs admin) | 1.02s |
| `lateral_movement` | TP | `NS-LATERAL-001` | 1.01s |
| `c2_beaconing` | skipped | no PID attribution in replay | — |
| `normal` | 1 low/medium alert | `NS-DNS-002` (fast-replay compression) | 1.02s |

Verdict: **PASS** - tp_rate 1.00 (5/5 scored), benign critical/high 0, benign
low/medium 1 (budget 2), median latency 1.02s, entity accuracy 1.00.

> **Honest caveats:** these numbers are on *generated* lab traffic, not on real Kali.
> `latency` = the pipeline delay from replay start until the first alert is persisted; the
> wall-clock time from a live attack's T0 to detection will be higher. Fast replay
> (`--speed 0`) compresses wall-clock time - that is why `NS-DNS-002` fired on the benign
> run; at `--speed 1.0` it does not appear (only a low `NS-ANOM-001`). Process-entity rules
> (`NS-C2-001`, `NS-EXFIL-001`) are `skipped` in replay because they need socket→PID
> attribution.

## 2e. Auto-push on every change (optional)

```bash
.venv/Scripts/python autopush.py           # foreground watcher (Ctrl+C to stop)
make watch                                 # same command
.venv/Scripts/python autopush.py --once    # sync once and exit
bash sync.sh "fix: message"                # manual one-shot commit + push
```

The watcher polls `git status --porcelain` every 2s and, after a 2.5s debounce, runs
`git add -A` → commit → `git push origin <branch>`.
`.gitignore` is respected, so `.env`, `data/`, `logs/`, `*.db` and `*.pcap`
are never pushed.

If the push fails the commit stays **local** (no work is lost), the terminal shows a
`PUSH FAIL` block with git's real error and its fix (new commits on the remote →
`git pull --rebase`; auth → `gh auth login`; network → retry), and the watcher retries on
its own every 30s. Tuning: `--interval`, `--debounce`,
`--retry`, `--message`.

## 3. Wiring up Kali (real attack testing)

This machine currently has:

* **`Ethernet 3` = VirtualBox Host-Only adapter = `192.168.56.1`** ← sensor interface
* `WiFi` = `10.91.48.81` (uplink, not the lab)

NetSentry already auto-selects `192.168.56.1` because of `ip_hint` in
`config/capture.yaml`. So:

1. Kali VM → Settings → Network → Adapter 1 → **Host-only Adapter** (same one).
2. In Kali: `ip a` → should get something like `192.168.56.10x`.
3. Verify reachability from Kali:

   ```bash
   ping -c 3 192.168.56.1
   ```

4. Start NetSentry, then confirm in the dashboard **Live events** page that your pings
   appear (protocol ICMP) and on **System health** that `packets_seen` is rising.

### Attack → rule mapping (what to run and what must fire)

| # | Kali command | Expected alert | Rule |
|---|---|---|---|
| 1 | `nmap -sS -p 1-200 192.168.56.1` | TCP SYN port scan, HIGH | `NS-RECON-001` |
| 2 | `nmap -sU --top-ports 40 192.168.56.1` | UDP port scan, MEDIUM | `NS-RECON-002` |
| 3 | `nmap -sn 192.168.56.0/24` | ICMP host discovery sweep, MEDIUM | `NS-RECON-003` |
| 4 | `hydra -l root -P /usr/share/wordlists/rockyou.txt ssh://192.168.56.1` | Brute force, HIGH | `NS-RECON-004` |
| 5 | `for i in $(seq 1 60); do dig +short $(head -c 60 /dev/urandom \| base64 \| tr -d '=+/' \| head -c 50).tunnel.lab @192.168.56.1; done` | DNS tunnelling, HIGH | `NS-DNS-001` |
| 6 | `dd if=/dev/zero bs=1M count=8 \| nc 192.168.56.1 4444` (listener on host) | Data exfiltration, CRITICAL | `NS-EXFIL-001` |
| 7 | `crackmapexec smb 192.168.56.0/24` | Lateral movement, HIGH | `NS-LATERAL-001` |
| 8 | `hping3 --flood -p 80 192.168.56.1` (short bursts only) | Volumetric flood, HIGH | `NS-DOS-001` |
| 9 | `while true; do curl -s -m 2 http://192.168.56.1:8080/ping >/dev/null; sleep 5; done` | C2 beaconing, HIGH | `NS-C2-001` |

Rules 6 and 9 are **process-entity** rules: they need socket→PID correlation, which
needs NetSentry to run **as Administrator** on Windows for full socket visibility.
Rules 1–5, 7, 8 are **IP-entity** rules and work without admin.

### Measured with the Kali VM on this machine

Kali 2025.2 (`192.168.56.101`) attacked the sensor (`192.168.56.1`) in `monitor-only` mode;
latency is first packet → persisted alert, and packets went 8,801 → 20,268 during the run.
Full record with every command and note: `docs/evidence/kali_verification.json`.

| Attack from Kali | Rule that fired | Latency |
|---|---|---|
| `nmap -sT -p 1-200` | `NS-RECON-001` (high, 80.5) | 4.95 s |
| 120 datagrams over 40 UDP ports | `NS-RECON-002` (medium, 47.7) | 0.32 s |
| ping sweep over 8 hosts | `NS-RECON-003` (medium, 55.8) | 0.94 s |
| 15 long unique DNS queries | `NS-DNS-001` (medium, 66.8) | 12.62 s |
| 25 connection attempts to port 22 | `NS-RECON-004` (high, 73.3) | 6.83 s |
| 2,000-datagram UDP burst | `NS-DOS-001` (high, 83.2) | 0.85 s |
| 6.3 MB Kali → sensor | `NS-EXFIL-002` (high, 82.1) | 3.08 s |
| 6.3 MB sensor → Kali | `NS-EXFIL-001` on `python.exe` | 33 s |
| 10 beacons to a listener on Kali | `NS-C2-001` on `python.exe` | 14.6 s |
| SMB attempts to 4 hosts | `NS-LATERAL-001` (medium, 69.1) | 2.53 s |

Two attacks needed honest setup: `nmap -sU` refuses to run without root, so the UDP sweep is
120 datagrams over 40 ports sent as a normal user; and a /24 with only two hosts cannot
produce an 8-host ping sweep, so eight secondary IPs were added to the sensor adapter for that
single test and removed afterwards.

The run also found a real bug: process connection starts were counted from **both**
directions, so every reply from the server added a zero-length interval and `interval_cv`
became 1.0 — a beacon to a live C2 server could never match `NS-C2-001`. Counting outbound
starts only fixed it (`features/process_features.py`); the beacon in the table is after that
change.

Timing notes:

* A rule needs its `min_events` inside the configured window (see `config/detection_rules.yaml`).
* Same rule + same entity fires at most once per `cooldown_seconds` (45–120s).
* The Isolation Forest needs `min_samples: 300` feature vectors before it scores
  (roughly 2–5 minutes of normal traffic). Until then the risk score is
  **rule-only** — that is intentional, so a warming-up model cannot downgrade alerts.

---

## 4. How detection works

```
packet ──► parse (metadata only) ──► socket table lookup ──► feature engine
                                                              │
                    every 1s ──► YAML rules (windowed) ───────┤
                                 └► Isolation Forest ─────────┤
                                                              ▼
                            risk = rules/anomaly (+forecast later)
                                                              ▼
                                   severity band ──► alert + evidence ──► SQLite
```

* **Features** are computed per entity: `source_ip`, `destination_ip`, `process`.
* **Rule score** = severity base (low 30 / medium 50 / high 70 / critical 92) +
  margin bonus (up to 12) for how far thresholds were exceeded.
* **Risk** = `0.40·rule + 0.30·anomaly + 0.30·forecast`, normalised over whichever
  inputs are actually available. With no forecast this reproduces the documented
  detection-only formula `(4·rule + 3·anomaly) / 7`.
* **Severity** = Low `[0,40)`, Medium `[40,70)`, High `[70,90)`, Critical `[90,100]`.
* Every alert stores **evidence**: which conditions were met, observed vs threshold
  values, top ports/destinations, DNS name samples, risk breakdown. No payload.

---

## 5. Configuration

| File | Purpose |
|---|---|
| `config/settings.yaml` | mode, paths, intervals, risk weights, severity bands, privacy |
| `config/capture.yaml` | interface (`auto` + `ip_hint`), BPF filter, flow timeouts, replay speed |
| `config/detection_rules.yaml` | 10 detection rules (window, conditions, cooldown) |
| `config/assets.yaml` | asset sensitivity profiles (used by Phase 2 thresholds) |
| `config/forecasting.yaml` | Model A/B settings + per-class thresholds (Phase 2) |
| `config/prevention_policy.yaml` | soft/hard thresholds, reversibility, allowlist (Phase 3) |
| `config/evaluation.yaml` | acceptance ground truth: scenario→expected rules, targets (Phase 4) |

Environment overrides: `NETSENTRY_MODE`, `NETSENTRY_INTERFACE`, `NETSENTRY_IP_HINT`,
`NETSENTRY_API_HOST`, `NETSENTRY_API_PORT`, `NETSENTRY_DB`, `NETSENTRY_LOG_LEVEL`,
`NETSENTRY_API_TOKEN`. Copy `.env.example` → `.env` and the values load directly
(real shell environment variables still take priority).

**API token (optional; required before using the API outside loopback).** Setting
`NETSENTRY_API_TOKEN` makes every `/api/*` call require `Authorization: Bearer <token>`
(only `/api/health` stays public, for the docker healthcheck); the dashboard reads the same
env var and sends the token, so set the **same value in both processes**:

```bash
# keep the token in .env (gitignored), never inline in shell history
echo "NETSENTRY_API_TOKEN=$(python -c "import secrets; print(secrets.token_urlsafe(24))")" >> .env
.venv/Scripts/python run_netsentry.py run            # with the API token
.venv/Scripts/python -m streamlit run src/netsentry/dashboard/app.py
```

---

## 6. UI ↔ API reference

| Page | Endpoint |
|---|---|
| Home / live overview | `GET /api/dashboard/overview` |
| Live events | `GET /api/events/flows` |
| Flow explorer | `GET /api/events/stats`, `/timeseries`, `/top-talkers` |
| Alerts | `GET /api/alerts`, `POST /api/alerts/{id}/ack` |
| Processes | `GET /api/host/processes` |
| System health | `GET /api/health`, `GET /api/system` |
| Forecasts (Phase 2) | `GET /api/forecasts` |
| Actions (Phase 3) | `GET /api/actions`, `/api/actions/policy`, `GET /api/actions/{id}`, `POST /api/actions/propose`, `POST /api/actions/{id}/approve`, `/reject`, `/rollback` |

Dashboard page URLs (explicit `url_path`, direct bookmarks work): `/` for the live overview
(Streamlit's default page), then `/alerts`, `/flows`, `/forecasts`, `/live-events`,
`/processes`, `/system-health`, `/actions`.

---

## 7. Honest limitations

1. **Admin rights.** Capture works without admin (verified), but full
   `psutil.net_connections()` visibility — needed for reliable process attribution and
   later firewall actions — needs an elevated terminal.
2. **No payload storage, by design.** `snaplen: 2048` keeps headers and the TLS
   ClientHello only; bodies are dropped, cookies and
   `Authorization` headers never parsed. HTTPS is never decrypted. This means
   content-based detection is out of scope.
3. **Process rules need a PID.** `NS-EXFIL-001` and `NS-C2-001` only fire for
   process-attributed flows, and attribution needs an elevated NetSentry plus a socket-table
   match. The path is verified twice on this host. `python tools_verify_process_rules.py`
   pushes a process-attributed 6 MB transfer and an 8-connection beacon through the real
   `FeatureEngine → RuleEngine → DetectionService → risk/evidence` objects
   (`docs/evidence/process_rules_verify.json`). `python tools_verify_process_rules_live.py` then does
   it with **real captured packets**: a child process sends a 6 MB UDP burst and a
   10-connection, 2 s beacon over the host-only adapter, and both rules fire with
   `python.exe` and the PID in the evidence (`passed: true`,
   `docs/evidence/process_rules_live.json`). Windows' UDP table carries no remote address, so UDP
   attribution falls back to the outbound source port (outbound only,
   `tests/test_socket_attribution.py`) - before that fix
   every UDP flow stayed
   "unknown process". Cross-host is verified as well: with the Kali VM attacking
   `192.168.56.1`, both rules fire on that traffic (section 3).
4. **Anomaly model warm-up.** A model loaded from `models/anomaly_model.joblib` now stays
   `ready` across restarts: the state used to be downgraded to `warming_up` while the loaded
   model was already scoring (fixed). A restarted runtime now reports
   `state: ready` with `samples_buffered: 77, trained_samples: 472` instead of `warming_up`.
   A cold start without a model file still buffers 300 vectors; rules keep detecting
   meanwhile and the dashboard shows the progress.
5. **Docker on Windows cannot capture** the host's traffic. Use native run on Windows;
   `docker-compose.yml` targets a Linux host with `network_mode: host`.
6. **Prevention is opt-in and dry-run by default.** `monitor-only` mode records nothing;
   `soft-prevention`/`hard-containment` only create proposals, and every action needs
   approval. With `dry_run: true`, even after approval only planned commands are saved.
   The plan → execute → inverse flow is covered by `tests/test_prevention.py` and proven on
   this machine:
   `python tools_verify_prevention.py` in an elevated shell adds two scoped firewall rules
   and two `New-NetQosPolicy` throttles (1 Mbps) for an unused lab IP, confirms them
   (rule present / policy present with `ThrottleRate: 1 MBits/sec`), rolls both back with
   the inverse commands and confirms they are gone (`passed: true`,
   `docs/evidence/prevention_verify.json`).
7. **Windows vs Linux actions.** On Windows, `netsh advfirewall` (block) and PowerShell
   `New-NetQosPolicy` (rate limit) are used; on Linux, `iptables`. `process_terminate` is
   not reversible, so rollback refuses it. `host_isolate` is deliberately not scripted — the
   config sets `executor: manual` and the executor returns `unsupported` (sensor lock-out
   risk).
8. **Prevention numbers depend on lab forecasts.** The decision engine triggers on forecast
   probability + independent signals. The forecast did serve live during the Kali run
   (`c2_beaconing` on `192.168.56.101`, P 0.76), but the Model B cutoffs are still calibrated
   on generated lab traffic — real-attack calibration is the remaining gap, not the pipeline.
9. **Auth is optional and off by default.** Setting `NETSENTRY_API_TOKEN` enforces the
   bearer token (health/docs stay public); without a token do not expose the API/dashboard
   outside the lab network. Per-user accounts / roles do not exist yet — there is one shared
   token.
10. **Single-run replay anomaly behaviour.** Isolation Forest warms up on each run's own
    traffic, so a 150s benign replay can raise a low `NS-ANOM-001` at its tail.
    On a 30–60 min baseline this is not expected; that is why the acceptance targets allow
    `<= 2` low/medium alerts rather than `0` (`config/evaluation.yaml`).

---

## 8. Layout (what exists now)

```
netsentry/
├── .github/workflows/      # CI: ruff + pytest (ubuntu, py 3.11 + 3.13)
├── config/                 # 8 YAML files (evaluation.yaml = Phase 4 ground truth)
├── attack_generator/       # lab scenarios + pcap/metadata writer
├── training/               # dataset build, Model A/B training, calibration, evaluation
├── src/netsentry/
│   ├── main.py             # runtime + CLI (run/api/replay/evaluate/doctor/rules/init-db/interfaces)
│   ├── settings.py database.py models.py schemas.py utils.py logging_setup.py
│   ├── capture/            # sniffer, packet_parser, flow_aggregator, queue_manager, capture_health
│   ├── host/               # process_collector, socket_collector, resource_collector, host_event_builder
│   ├── correlation/        # correlation_engine, event_normalizer, sequence_builder
│   ├── features/           # feature_engine, network/process/dns/baseline features
│   ├── detection/          # rule_engine, anomaly_detector, detection_service, evidence_builder
│   ├── risk/               # risk_engine, severity_engine, explanation_engine
│   ├── storage/            # event, alert, forecast, action repositories
│   ├── forecasting/        # horizon_risk_model, next_event_model, forecast/priority/threshold services
│   ├── prevention/         # policy, decision_engine, executor, service (approval queue)
│   ├── evaluation/         # acceptance benchmark, expectations, markdown report (Phase 4)
│   ├── api/                # app + 6 route modules
│   └── dashboard/          # app (st.navigation router) + components + api_client + 8 views
├── tools_verify_prevention.py      # elevated: real firewall + QoS plan/execute/rollback proof
├── tools_verify_process_rules.py   # process-entity rules through the production pipeline
├── tools_verify_process_rules_live.py  # same rules, real captured UDP packets
├── tests/                  # 115 tests
└── docs/                   # architecture, runtime_flow, threat_model, privacy, evaluation,
                            # user_guide, workflow_mapping (docx ↔ code names), images/,
                            # evidence/ (sanitized copies of the real run records)
```

Phase 2 modules are in place: `forecasting/`, `attack_generator/`, `training/`,
`storage/forecast_repository.py`, `run_attack_generator.py`, `models/*.joblib`
(`models/anomaly_model.joblib` is built at runtime). Joblibs and `data/` are gitignored —
on a fresh clone you must run training first (section 2c).

Not built yet: `storage/evidence_repository.py`. Model-level evaluation still comes from
`training/evaluate_models.py` + `models/evaluation_report.json`; detection
acceptance comes from `run_netsentry.py evaluate` (section 2d).

---

## 9. Safety

The default mode is `monitor-only`: capture + detection, no action. Prevention
(`soft-prevention` / `hard-containment`) only runs when you enable the mode, and every
action only after approval + policy gating; with `dry_run: true` (default) only the plan is
recorded. `host_isolate` is deliberately manual. The API and dashboard have no
authentication - both run on loopback (`127.0.0.1`), so do not expose them on a public
interface. Use it only on networks you own or have written permission to test.
