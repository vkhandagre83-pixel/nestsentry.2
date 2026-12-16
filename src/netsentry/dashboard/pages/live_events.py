"""Live events: recent flows, filterable, auto-refresh."""

from __future__ import annotations

import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import streamlit as st

SRC = Path(__file__).resolve().parents[3]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from netsentry.dashboard import api_client, components  # noqa: E402
from netsentry.utils import human_bytes  # noqa: E402

components.page_setup(
    "Live events",
    "📡",
    "The newest flows as they are written to the database - filter, inspect, export",
)
components.sidebar_footer()

# Live clock in India Standard Time (UTC+5:30, no daylight saving). It refreshes
# together with the page (every 3s while auto refresh is on).
_IST = timezone(timedelta(hours=5, minutes=30), name="IST")
_now_ist = datetime.now(_IST)
st.markdown(
    '<div class="ns-nav"><span class="ns-pill">🕒 Live time (India, IST) '
    f'<strong style="margin-left:6px;color:#ffffff">{_now_ist.strftime("%d %b %Y · %H:%M:%S")} IST</strong>'
    "</span></div>",
    unsafe_allow_html=True,
)

with components.panel("Filters", "narrow the stream before you read it"):
    top = st.columns([2, 2, 1, 1])
    protocol = top[0].selectbox("App protocol", ["any", "dns", "http", "tls", "ssh", "smb", "rdp"], index=0)
    src_filter = top[1].text_input("Source IP contains", "")
    limit = top[2].number_input("Rows", min_value=20, max_value=1000, value=200, step=20)
    # Default on: the page is called "Live events", so it must update itself.
    auto = top[3].checkbox("Auto refresh", value=True)
    if not auto:
        st.caption("Auto refresh is off - press R or the refresh button to reload.")

payload = api_client.flows(
    limit=int(limit),
    src_ip=src_filter or None,
    app_protocol=None if protocol == "any" else protocol,
)

if components.api_guard(payload):
    rows = payload.get("flows", [])
    frame = components.flows_dataframe(rows)

    sources = {row.get("src_ip") for row in rows if row.get("src_ip")}
    bytes_out = sum(int(row.get("bytes_out") or 0) for row in rows)
    bytes_in = sum(int(row.get("bytes_in") or 0) for row in rows)
    components.kpi_grid(
        [
            ("Flows shown", f"{len(rows):,}", f"limit {int(limit)}", components.ACCENT, "activity"),
            ("Sources", len(sources), "distinct source IPs", "#22d3ee", "target"),
            ("Bytes out", human_bytes(bytes_out), "in this result set", components.SEVERITY_COLORS["high"], "layers"),
            ("Bytes in", human_bytes(bytes_in), "in this result set", components.SEVERITY_COLORS["low"], "layers"),
        ]
    )
    st.write("")

    with components.panel(
        "Recent flows",
        f"{payload.get('count', 0)} flow(s) · newest first · updated {datetime.now(_IST).strftime('%H:%M:%S')} IST",
    ):
        if frame.empty:
            components.empty_state(
                "No flows found. Is live capture running? Start `python run_netsentry.py run` "
                "and send traffic from the lab VM."
            )
        else:
            st.dataframe(frame, width="stretch", hide_index=True, height=520)
            st.download_button(
                "Download CSV",
                data=frame.to_csv(index=False).encode("utf-8"),
                file_name="netsentry_flows.csv",
                mime="text/csv",
            )

if auto:
    time.sleep(3)
    st.rerun()
