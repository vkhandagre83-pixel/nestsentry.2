"""Shared Streamlit UI pieces: theme, cards, panels, charts and guards."""

from __future__ import annotations

import html
from contextlib import contextmanager
from typing import Any, Iterator

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

SEVERITY_COLORS = {
    "critical": "#fb7185",
    "high": "#fb923c",
    "medium": "#fbbf24",
    "low": "#38bdf8",
}

_ICONS = {
    "shield": '<path d="M12 3l7 3v6c0 4-3 7-7 9-4-2-7-5-7-9V6l7-3z"/>',
    "activity": '<path d="M3 12h4l3-7 4 14 3-7h4"/>',
    "layers": '<path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5"/>',
    "bell": '<path d="M12 4a5 5 0 00-5 5v4l-2 3h14l-2-3V9a5 5 0 00-5-5z"/><path d="M10 19a2 2 0 004 0"/>',
    "target": '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3.4"/>',
    "bolt": '<path d="M13 2L4 14h6l-1 8 9-12h-6l1-8z"/>',
    "archive": '<path d="M3 7h18v4H3z"/><path d="M5 11v9h14v-9"/><path d="M10 15h4"/>',
    "shield-check": '<path d="M12 3l7 3v6c0 4-3 7-7 9-4-2-7-5-7-9V6l7-3z"/><path d="M9 12l2 2 4-4"/>',
}


def _icon_markup(name: str | None) -> str:
    """Inline monochrome SVG icon (or the raw text when it is not a known name)."""
    if not name:
        return ""
    mark = _ICONS.get(name)
    if mark is None:
        return name
    return f'<svg viewBox="0 0 24 24">{mark}</svg>'


ACCENT = "#6d7cff"
ACCENT_SOFT = "rgba(109, 124, 255, 0.14)"
SURFACE = "#0f172a"
SURFACE_BORDER = "rgba(148, 163, 184, 0.16)"
TEXT_MUTED = "#8f9dbb"
GOOD = "#34d399"
WARN = "#fbbf24"
BAD = "#fb7185"

_THEME_CSS = """
<style>
  :root {
    --ns-accent: #6d7cff;
    --ns-accent-2: #22d3ee;
    --ns-surface: rgba(15, 23, 42, 0.72);
    --ns-surface-strong: rgba(17, 26, 46, 0.92);
    --ns-border: rgba(148, 163, 184, 0.16);
    --ns-muted: #8f9dbb;
    --ns-text: #e8eeff;
  }

  /* ---------------------------------------------------------------- shell -- */
  .stApp {
    background:
      radial-gradient(1100px 520px at 6% -8%, rgba(109, 124, 255, 0.22), transparent 62%),
      radial-gradient(900px 460px at 98% 0%, rgba(34, 211, 238, 0.12), transparent 58%),
      linear-gradient(180deg, #070b16 0%, #070b16 100%);
  }
  .stApp::before {
    content: ""; position: fixed; inset: 0; pointer-events: none; z-index: 0;
    background-image:
      linear-gradient(rgba(148, 163, 184, 0.045) 1px, transparent 1px),
      linear-gradient(90deg, rgba(148, 163, 184, 0.045) 1px, transparent 1px);
    background-size: 46px 46px;
    mask-image: radial-gradient(circle at 50% 0%, black, transparent 78%);
  }
  header[data-testid="stHeader"] {background: transparent;}
  /* Keep the toolbar: it holds the "Expand sidebar" button that opens the page
     menu when the browser window is narrow. Hide only the deploy/menu items. */
  #MainMenu, footer, [data-testid="stAppDeployButton"],
  [data-testid="stDecoration"], [data-testid="stToolbarActions"] {display: none !important;}
  /* Always show a clear button to open the page menu. */
  [data-testid="stExpandSidebarButton"],
  [data-testid="stExpandSidebarButton"] button {
    display: inline-flex !important; visibility: visible !important; opacity: 1 !important;
    width: 2.3rem; height: 2.3rem; margin: 0.55rem 0 0 0.6rem;
    align-items: center; justify-content: center; border-radius: 10px;
    background: rgba(109, 124, 255, 0.18); border: 1px solid var(--ns-border);
    color: #c3cdea !important;
  }
  [data-testid="stExpandSidebarButton"] button:hover {
    background: rgba(109, 124, 255, 0.32); color: #ffffff !important;
  }
  [data-testid="stExpandSidebarButton"] svg {fill: #c3cdea !important;}
  [data-testid="stSidebarHeader"] {padding-bottom: 0.25rem;}
  .block-container {
    padding-top: 2.4rem; padding-bottom: 3.4rem; max-width: 1480px; z-index: 1;
  }
  html, body, [class*="css"] {
    font-family: "Segoe UI Variable Display", "Segoe UI", Inter, -apple-system,
      BlinkMacSystemFont, "Helvetica Neue", Arial, sans-serif;
    color: var(--ns-text);
  }
  h1, h2, h3, h4 {letter-spacing: -0.025em; color: var(--ns-text);}
  a {color: #a9b6ff;}

  /* --------------------------------------------------------------- sidebar -- */
  section[data-testid="stSidebar"] {
    background: linear-gradient(180deg, rgba(12, 19, 35, 0.98), rgba(7, 11, 22, 0.98));
    border-right: 1px solid var(--ns-border);
  }
  section[data-testid="stSidebar"] [data-testid="stSidebarNav"] a {
    border-radius: 10px; padding: 7px 10px; margin: 1px 0;
    color: #c3cdea; font-size: 0.92rem;
  }
  section[data-testid="stSidebar"] [data-testid="stSidebarNav"] a:hover {
    background: rgba(109, 124, 255, 0.13); color: #ffffff;
  }
  section[data-testid="stSidebar"] [data-testid="stSidebarNav"] a[aria-current="page"] {
    background: linear-gradient(90deg, rgba(109, 124, 255, 0.26), rgba(34, 211, 238, 0.10));
    color: #ffffff; font-weight: 600;
    box-shadow: inset 0 0 0 1px rgba(109, 124, 255, 0.38);
  }
  section[data-testid="stSidebar"] [data-testid="stSidebarNav"] span {color: inherit;}

  /* ------------------------------------------------------------------ hero -- */
  .ns-hero {
    display: flex; align-items: center; gap: 16px; flex-wrap: wrap;
    padding: 20px 24px; margin-bottom: 6px;
    border: 1px solid var(--ns-border); border-radius: 20px;
    background:
      radial-gradient(700px 220px at 0% 0%, rgba(109, 124, 255, 0.26), transparent 65%),
      linear-gradient(135deg, rgba(23, 33, 56, 0.92), rgba(11, 17, 31, 0.72));
    box-shadow: 0 18px 40px -28px rgba(2, 6, 23, 0.9), inset 0 1px 0 rgba(255, 255, 255, 0.04);
  }
  .ns-brand {
    width: 48px; height: 48px; flex: 0 0 48px; border-radius: 14px;
    display: flex; align-items: center; justify-content: center;
    font-weight: 800; font-size: 1.02rem; letter-spacing: 0.02em; color: #ffffff;
    background: linear-gradient(135deg, #6d7cff, #22d3ee);
    box-shadow: 0 10px 26px -12px rgba(109, 124, 255, 0.9);
  }
  .ns-hero-copy {min-width: 220px;}
  .ns-hero-eyebrow {
    font-size: 0.68rem; letter-spacing: 0.18em; text-transform: uppercase;
    color: #93a3ff; margin: 0 0 4px;
  }
  .ns-hero-title {font-size: 1.6rem; font-weight: 650; margin: 0; line-height: 1.15;}
  .ns-hero-sub {font-size: 0.86rem; color: var(--ns-muted); margin: 5px 0 0;}
  .ns-hero-chips {margin-left: auto; display: flex; gap: 8px; flex-wrap: wrap; justify-content: flex-end;}

  /* ------------------------------------------------------------- chips/pill -- */
  .ns-pill, .ns-chip {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 6px 13px; border-radius: 999px; font-size: 0.78rem; font-weight: 550;
    border: 1px solid var(--ns-border); background: rgba(9, 15, 28, 0.66);
    color: #d5deff; white-space: nowrap;
  }
  .ns-chip-label {color: var(--ns-muted); font-weight: 500;}
  .ns-dot {
    width: 7px; height: 7px; border-radius: 50%; display: inline-block;
    box-shadow: 0 0 0 3px rgba(255, 255, 255, 0.06);
  }

  /* ------------------------------------------------------------------- kpi -- */
  .ns-kpi {
    position: relative; overflow: hidden;
    border: 1px solid var(--ns-border); border-radius: 16px;
    padding: 15px 17px 14px; background: var(--ns-surface);
    box-shadow: 0 14px 34px -30px rgba(2, 6, 23, 1), inset 0 1px 0 rgba(255, 255, 255, 0.035);
    min-height: 112px;
    transition: transform 140ms ease, border-color 140ms ease;
  }
  .ns-kpi:hover {transform: translateY(-2px); border-color: rgba(109, 124, 255, 0.42);}
  .ns-kpi::after {
    content: ""; position: absolute; inset: 0 auto 0 0; width: 3px;
    background: var(--ns-kpi-accent, var(--ns-accent));
    box-shadow: 0 0 22px var(--ns-kpi-accent, var(--ns-accent));
  }
  .ns-kpi-top {display: flex; align-items: center; justify-content: space-between; gap: 10px;}
  .ns-kpi-label {
    font-size: 0.7rem; letter-spacing: 0.12em; text-transform: uppercase;
    color: var(--ns-muted); font-weight: 600;
  }
  .ns-kpi-icon {
    font-size: 0.95rem; width: 30px; height: 30px; border-radius: 10px;
    display: flex; align-items: center; justify-content: center;
    background: rgba(109, 124, 255, 0.11); color: var(--ns-kpi-accent, var(--ns-accent));
    box-shadow: inset 0 0 0 1px rgba(148, 163, 184, 0.12);
  }
  .ns-kpi-icon svg {width: 15px; height: 15px; stroke: currentColor; fill: none;
    stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round;}
  .ns-kpi-value {
    font-size: 1.85rem; font-weight: 650; line-height: 1.12; margin-top: 10px;
    font-variant-numeric: tabular-nums; letter-spacing: -0.03em;
  }
  .ns-kpi-sub {font-size: 0.75rem; color: var(--ns-muted); margin-top: 6px;}

  /* --------------------------------------------------------------- section -- */
  .ns-section {display: flex; align-items: baseline; gap: 12px; margin: 26px 0 10px;}
  .ns-section-title {font-size: 1.02rem; font-weight: 650; letter-spacing: -0.01em;}
  .ns-section-note {font-size: 0.78rem; color: var(--ns-muted);}
  .ns-section::after {
    content: ""; flex: 1; height: 1px; margin-left: 4px;
    background: linear-gradient(90deg, rgba(148, 163, 184, 0.22), transparent);
  }
  .ns-panel-head {display: flex; align-items: baseline; gap: 10px; margin: 0 0 4px;}
  .ns-panel-title {font-size: 0.95rem; font-weight: 650;}
  .ns-panel-note {font-size: 0.76rem; color: var(--ns-muted);}

  /* ------------------------------------------------------- streamlit cards -- */
  div[data-testid="stVerticalBlockBorderWrapper"] {
    border-radius: 18px;
    border: 1px solid var(--ns-border);
    background:
      linear-gradient(180deg, rgba(17, 26, 46, 0.86), rgba(10, 16, 30, 0.78));
    box-shadow: 0 18px 44px -34px rgba(2, 6, 23, 1), inset 0 1px 0 rgba(255, 255, 255, 0.035);
    padding: 6px 6px;
  }
  div[data-testid="stVerticalBlockBorderWrapper"] > div {padding: 6px 8px;}

  /* ---------------------------------------------------------------- inputs -- */
  div[data-baseweb="select"] > div, div[data-baseweb="input"] > div, .stTextInput input,
  .stNumberInput input, .stDateInput input {
    background: rgba(9, 15, 28, 0.85) !important;
    border-color: var(--ns-border) !important; border-radius: 11px !important;
  }
  .stSlider [data-baseweb="slider"] div[role="slider"] {box-shadow: 0 0 0 4px rgba(109, 124, 255, 0.18);}
  .stButton > button {
    border-radius: 11px; border: 1px solid var(--ns-border);
    background: rgba(15, 23, 42, 0.9); color: #dbe3ff; font-weight: 550;
    transition: all 140ms ease;
  }
  .stButton > button:hover {border-color: rgba(109, 124, 255, 0.6); color: #ffffff;}
  .stButton > button[kind="primary"] {
    background: linear-gradient(135deg, #6d7cff, #4f7dff);
    border: 1px solid rgba(109, 124, 255, 0.7); color: #ffffff;
    box-shadow: 0 12px 26px -16px rgba(109, 124, 255, 0.9);
  }
  .stDownloadButton > button {border-radius: 11px;}

  /* -------------------------------------------------------------- content -- */
  div[data-testid="stDataFrame"], div[data-testid="stTable"] {
    border-radius: 14px; overflow: hidden; border: 1px solid var(--ns-border);
  }
  div[data-testid="stMetric"] {
    border: 1px solid var(--ns-border); border-radius: 14px;
    padding: 12px 14px; background: rgba(17, 26, 46, 0.7);
  }
  div[data-testid="stMetricLabel"] p {
    font-size: 0.72rem !important; letter-spacing: 0.1em; text-transform: uppercase;
    color: var(--ns-muted) !important;
  }
  details[data-testid="stExpander"] {
    border: 1px solid var(--ns-border) !important; border-radius: 15px !important;
    background: rgba(13, 20, 36, 0.62); overflow: hidden;
  }
  details[data-testid="stExpander"] summary {font-weight: 550;}
  div[data-testid="stJson"] {border-radius: 14px; overflow: hidden;}
  hr {border-color: var(--ns-border);}
  .stAlert {border-radius: 14px;}

  /* --------------------------------------------------------------- extras -- */
  .ns-empty {
    border: 1px dashed var(--ns-border); border-radius: 16px;
    padding: 30px; text-align: center; color: var(--ns-muted); font-size: 0.88rem;
    background: rgba(10, 16, 30, 0.45);
  }
  .ns-alert {
    border: 1px solid var(--ns-border); border-radius: 14px;
    padding: 14px 18px; margin-bottom: 10px;
    background: linear-gradient(135deg, rgba(19, 28, 49, 0.9), rgba(11, 17, 31, 0.72));
    box-shadow: inset 3px 0 0 var(--ns-alert-accent, var(--ns-accent));
  }
  .ns-alert-head {display: flex; align-items: center; gap: 10px; flex-wrap: wrap;}
  .ns-alert-title {font-size: 1rem; font-weight: 620; margin: 0;}
  .ns-alert-meta {font-size: 0.78rem; color: var(--ns-muted); margin-top: 6px;}
  .ns-risk {
    margin-left: auto; font-size: 0.78rem; font-weight: 700;
    padding: 3px 10px; border-radius: 999px; font-variant-numeric: tabular-nums;
    background: rgba(109, 124, 255, 0.15); color: #c7d0ff;
    border: 1px solid rgba(109, 124, 255, 0.35); white-space: nowrap;
  }
  .ns-badge {
    padding: 2px 9px; border-radius: 999px; font-size: 0.7rem; font-weight: 700;
    letter-spacing: 0.06em; text-transform: uppercase;
  }
  .ns-foot {font-size: 0.76rem; color: var(--ns-muted);}
  .ns-table {width: 100%; border-collapse: collapse; font-size: 0.86rem;}
  .ns-table th {
    text-align: left; font-size: 0.68rem; letter-spacing: 0.11em; text-transform: uppercase;
    color: var(--ns-muted); font-weight: 600; padding: 6px 10px 9px;
    border-bottom: 1px solid var(--ns-border);
  }
  .ns-table td {
    padding: 9px 10px; border-bottom: 1px solid rgba(148, 163, 184, 0.08);
    color: #dbe3ff; vertical-align: middle;
  }
  .ns-table tr:last-child td {border-bottom: none;}
  .ns-table tr:hover td {background: rgba(109, 124, 255, 0.06);}
  .ns-table .num {text-align: right; font-variant-numeric: tabular-nums;}
  .ns-table .mono {font-family: ui-monospace, "Cascadia Mono", Consolas, monospace; font-size: 0.8rem;
    color: #a9b6ff; white-space: nowrap;}
  .ns-table .muted {color: var(--ns-muted);}

  /* ------------------------------------------------------------- page nav -- */
  .ns-nav {display: flex; flex-wrap: wrap; gap: 8px; margin: 12px 0 2px;}
  .ns-nav a {
    display: inline-flex; align-items: center; gap: 6px; padding: 7px 13px;
    border-radius: 999px; border: 1px solid var(--ns-border);
    background: rgba(9, 15, 28, 0.66); color: #d5deff !important;
    text-decoration: none !important; font-size: 0.82rem; font-weight: 550;
    white-space: nowrap;
  }
  .ns-nav a:hover {border-color: rgba(109, 124, 255, 0.6); background: rgba(109, 124, 255, 0.2); color: #ffffff !important;}
</style>
"""


# Top page menu. It is always visible, also when the browser window is narrow
# and Streamlit hides the sidebar.
_NAV_ITEMS = (
    ("🛡️", "Live overview", "/"),
    ("🚨", "Alerts", "/alerts"),
    ("🧭", "Flow explorer", "/flows"),
    ("🔮", "Forecasts", "/forecasts"),
    ("📡", "Live events", "/live-events"),
    ("🧠", "Processes", "/processes"),
    ("🩺", "System health", "/system-health"),
    ("🛠️", "Response actions", "/actions"),
)


def _nav_markup() -> str:
    links = "".join(
        f'<a href="{href}" target="_self">{icon} {label}</a>' for icon, label, href in _NAV_ITEMS
    )
    return f'<nav class="ns-nav" aria-label="Pages">{links}</nav>'


def page_setup(title: str, icon: str = "🛡️", subtitle: str | None = None, eyebrow: str = "NetSentry") -> None:
    st.set_page_config(
        page_title=f"NetSentry · {title}",
        page_icon=icon,
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(_THEME_CSS, unsafe_allow_html=True)
    st.markdown(
        f"""
        <div class="ns-hero">
          <div class="ns-brand">NS</div>
          <div class="ns-hero-copy">
            <p class="ns-hero-eyebrow">{eyebrow}</p>
            <p class="ns-hero-title">{title}</p>
            <p class="ns-hero-sub">{subtitle or "Local network telemetry, detection and response lab"}</p>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown(_nav_markup(), unsafe_allow_html=True)


def section(title: str, note: str = "") -> None:
    st.markdown(
        f'<div class="ns-section"><span class="ns-section-title">{title}</span>'
        f'<span class="ns-section-note">{note}</span></div>',
        unsafe_allow_html=True,
    )


@contextmanager
def panel(title: str = "", note: str = "") -> Iterator[None]:
    """A bordered glass card. Charts and tables drawn inside stay in the card."""
    with st.container(border=True):
        if title:
            st.markdown(
                f'<div class="ns-panel-head"><span class="ns-panel-title">{title}</span>'
                f'<span class="ns-panel-note">{note}</span></div>',
                unsafe_allow_html=True,
            )
        yield


def kpi_grid(items: list[tuple], accent: str | None = None) -> None:
    """Render a row of KPI cards: (label, value, note?, accent?, icon?)."""
    columns = st.columns(len(items))
    for column, item in zip(columns, items, strict=True):
        values = list(item) + [None] * 5
        label, value, note, item_accent, icon = values[:5]
        column.markdown(
            f"""
            <div class="ns-kpi" style="--ns-kpi-accent:{item_accent or accent or ACCENT}">
              <div class="ns-kpi-top">
                <div class="ns-kpi-label">{label}</div>
                <div class="ns-kpi-icon">{_icon_markup(icon)}</div>
              </div>
              <div class="ns-kpi-value">{value}</div>
              <div class="ns-kpi-sub">{note or ""}</div>
            </div>
            """,
            unsafe_allow_html=True,
        )


def metric_row(items: list[tuple], accent: str | None = None) -> None:
    kpi_grid(items, accent)


def chips(items: list[tuple[str, str, str]]) -> None:
    """Right-aligned status chips: (label, value, colour)."""
    rendered = "".join(
        f'<span class="ns-chip"><span class="ns-dot" style="background:{color}"></span>'
        f'<span class="ns-chip-label">{label}</span> {value}</span>'
        for label, value, color in items
    )
    st.markdown(f'<div class="ns-hero-chips">{rendered}</div>', unsafe_allow_html=True)


def style_figure(figure: go.Figure, height: int = 300) -> go.Figure:
    """Apply the shared dark chart theme."""
    figure.update_layout(
        height=height,
        margin=dict(l=22, r=10, t=18, b=10),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(size=12, color="#c9d4f2"),
        xaxis=dict(showgrid=False, zeroline=False, linecolor=SURFACE_BORDER, ticks=""),
        yaxis=dict(gridcolor="rgba(148,163,184,0.10)", zeroline=False, ticks=""),
        legend=dict(orientation="h", yanchor="bottom", y=1.0, x=0, bgcolor="rgba(0,0,0,0)"),
        hoverlabel=dict(bgcolor="#0b1222", bordercolor=SURFACE_BORDER, font_color="#e8eeff"),
        bargap=0.32,
    )
    return figure


def api_guard(payload: dict[str, Any]) -> bool:
    """Show a friendly message when the API is down and return False."""
    if payload.get("error") == "api_unreachable":
        st.error(
            "The NetSentry API is unreachable. Start `python run_netsentry.py run` "
            "(or the `api` command), then refresh this page."
        )
        st.caption(f"Base URL: {payload.get('detail', '')}")
        return False
    if payload.get("error"):
        st.error(f"API error: {payload.get('error')} - {payload.get('detail', '')}")
        return False
    return True


def mode_banner(mode: str) -> None:
    palette = {
        "monitor-only": (GOOD, "Detect and alert only. No action is executed."),
        "soft-prevention": (WARN, "Reversible actions, only after approval."),
        "hard-containment": (BAD, "Disruptive actions, only after approval."),
    }
    color, note = palette.get(mode, (TEXT_MUTED, "Unknown mode."))
    st.markdown(
        f'<div class="ns-pill"><span class="ns-dot" style="background:{color}"></span>'
        f'Mode <strong>{mode}</strong> · {note}</div>',
        unsafe_allow_html=True,
    )


def severity_badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(str(severity).lower(), "#64748b")
    return (
        f"<span class='ns-badge' style='background:{color}22;color:{color};"
        f"border:1px solid {color}55'>{str(severity).upper()}</span>"
    )


def table(headers: list[str], rows: list[list], numeric: tuple[int, ...] = (), mono: tuple[int, ...] = ()) -> None:
    """A compact HTML table that always fits its card (no horizontal clipping).

    Every cell is escaped, so network-derived text (process names, DNS names) can
    never inject markup.
    """
    head = "".join(f"<th>{html.escape(str(name))}</th>" for name in headers)
    body = []
    for row in rows:
        cells = []
        for index, cell in enumerate(row):
            text = html.escape(str(cell))
            classes = []
            if index in numeric:
                classes.append("num")
            if index in mono:
                classes.append("mono")
            attr = ' class="' + " ".join(classes) + '"' if classes else ""
            cells.append(f"<td{attr}>{text}</td>")
        body.append(f"<tr>{''.join(cells)}</tr>")
    st.markdown(
        f'<table class="ns-table"><thead><tr>{head}</tr></thead>'
        f"<tbody>{''.join(body)}</tbody></table>",
        unsafe_allow_html=True,
    )


def empty_state(message: str) -> None:
    st.markdown(f'<div class="ns-empty">{message}</div>', unsafe_allow_html=True)


def flows_dataframe(rows: list[dict]) -> pd.DataFrame:
    if not rows:
        return pd.DataFrame()
    frame = pd.DataFrame(rows)
    keep = [
        "ts_end",
        "src_ip",
        "dst_ip",
        "dst_port",
        "protocol",
        "app_protocol",
        "packets",
        "bytes_out",
        "bytes_in",
        "direction",
        "process_name",
        "dns_qname",
        "tls_sni",
    ]
    frame = frame[[col for col in keep if col in frame.columns]]
    if "ts_end" in frame.columns:
        frame["time"] = pd.to_datetime(frame["ts_end"], unit="s", utc=True).dt.tz_convert("Asia/Kolkata")
        frame = frame.drop(columns=["ts_end"])
        frame = frame[["time"] + [c for c in frame.columns if c != "time"]]
    return frame.sort_values("time", ascending=False) if "time" in frame.columns else frame


def alerts_dataframe(rows: list[dict]) -> pd.DataFrame:
    if not rows:
        return pd.DataFrame()
    frame = pd.DataFrame(rows)
    frame["time"] = pd.to_datetime(frame["ts"], unit="s", utc=True).dt.tz_convert("Asia/Kolkata")
    frame["tags"] = frame["tags"].apply(lambda value: ", ".join(value) if isinstance(value, list) else value)
    columns = ["time", "severity", "risk_score", "rule_id", "entity_type", "entity_key", "title", "status"]
    return frame[[col for col in columns if col in frame.columns]]


def sidebar_footer() -> None:
    st.sidebar.divider()
    st.sidebar.caption("NetSentry · lab prototype")
    st.sidebar.caption(
        "Default mode is monitor-only. Evidence is metadata only - the payload is never stored."
    )
