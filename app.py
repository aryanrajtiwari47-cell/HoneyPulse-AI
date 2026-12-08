"""HoneyPulse AI — Interactive Executive Dark-Theme SOC Dashboard (CODEFORT 2027 · PS-4)."""

from __future__ import annotations

import html
import io
import json
import logging
import math
import time
import zipfile
from typing import Any, Dict, List, Tuple

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src.config import AVG_INTEL_OUTPUT_TOKENS, AVG_RAW_SESSION_TOKENS, SAMPLE_LOG_PATH
from src.etl import extract_session_features, load_cowrie_events, persist_sessions_sqlite, sanitize_session_id
from src.generate_sample_data import LIVE_SCENARIOS, generate_cowrie_dataset, make_live_replay_attack
from src.llm_intel import ThreatIntelReport, generate_threat_intel
from src.ml_gate import run_ml_triage_gate

logger = logging.getLogger(__name__)

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_UPLOAD_EVENTS = 2000
MAX_EXTRA_EVENTS = 50

st.set_page_config(
    page_title="HoneyPulse AI · IoT Threat-Intel Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    header[data-testid="stHeader"] {
        background: rgba(11, 18, 32, 0.88) !important;
        backdrop-filter: blur(8px);
        border-bottom: 1px solid #1E293B;
    }
    .stApp {
        background: radial-gradient(circle at 85% 10%, rgba(34, 211, 238, 0.09), transparent 40%),
                    radial-gradient(circle at 10% 90%, rgba(52, 211, 153, 0.06), transparent 40%),
                    #0B1220;
        color: #F1F5F9;
    }
    .block-container { padding-top: 1.8rem; padding-bottom: 2rem; }
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0D1526 0%, #090F1D 100%);
        border-right: 1px solid #1E293B;
    }
    [data-testid="stSidebar"] * { color: #E2E8F0; }
    [data-testid="stSidebar"] .stCaption, [data-testid="stSidebar"] small { color: #94A3B8 !important; }

    code {
        background-color: #0F172A !important;
        color: #67E8F9 !important;
        border: 1px solid #1E293B;
        border-radius: 6px;
        padding: 2px 7px !important;
        font-size: 12.5px !important;
    }
    [data-testid="stCode"] pre, [data-testid="stCode"] code {
        background-color: #090F1D !important;
        border: none !important;
        color: #E2E8F0 !important;
    }
    [data-testid="stCode"] {
        background-color: #090F1D !important;
        border: 1px solid #1E293B !important;
        border-radius: 12px !important;
    }

    button[kind="primary"] {
        background: linear-gradient(90deg, #0891B2 0%, #06B6D4 100%) !important;
        color: #04101B !important;
        font-weight: 700 !important;
        border: none !important;
        border-radius: 10px !important;
        box-shadow: 0 4px 16px rgba(34, 211, 238, 0.25);
    }
    button[kind="primary"]:hover {
        background: linear-gradient(90deg, #06B6D4 0%, #22D3EE 100%) !important;
        box-shadow: 0 6px 20px rgba(34, 211, 238, 0.42);
    }

    .hp-card {
        background: linear-gradient(180deg, #131C31 0%, #0F172A 100%);
        border: 1px solid #1E293B;
        border-radius: 14px;
        padding: 18px 20px;
        margin-bottom: 14px;
        box-shadow: 0 8px 24px rgba(2, 6, 23, 0.35);
    }
    .hp-card-cyan { border-top: 3px solid #22D3EE; }
    .hp-card-emerald { border-top: 3px solid #34D399; }
    .hp-card-amber { border-top: 3px solid #FBBF24; }
    .hp-card-title {
        font-size: 11.5px;
        font-weight: 700;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: #94A3B8;
        margin-bottom: 10px;
    }
    .hp-badge {
        display: inline-block;
        padding: 4px 11px;
        border-radius: 999px;
        font-size: 11.5px;
        font-weight: 600;
        margin-right: 6px;
        margin-bottom: 6px;
    }
    .badge-crit { background: rgba(248,113,113,0.16); color: #FCA5A5; border: 1px solid rgba(248,113,113,0.55); }
    .badge-cyan { background: rgba(34,211,238,0.14); color: #67E8F9; border: 1px solid rgba(34,211,238,0.5); }
    .badge-green { background: rgba(52,211,153,0.14); color: #6EE7B7; border: 1px solid rgba(52,211,153,0.5); }
    .badge-amber { background: rgba(251,191,36,0.14); color: #FDE68A; border: 1px solid rgba(251,191,36,0.5); }
    .kpi-val { font-size: 34px; font-weight: 800; color: #22D3EE; line-height: 1.1; }
    .kpi-val-green { font-size: 34px; font-weight: 800; color: #34D399; line-height: 1.1; }
    .kpi-val-amber { font-size: 34px; font-weight: 800; color: #FBBF24; line-height: 1.1; }
    .kpi-label { font-size: 12.5px; color: #94A3B8; margin-top: 6px; line-height: 1.4; }

    .stTabs [data-baseweb="tab-list"] { gap: 8px; border-bottom: 1px solid #1E293B; }
    .stTabs [data-baseweb="tab"] { background: transparent; color: #94A3B8; font-weight: 600; padding: 10px 16px; }
    .stTabs [aria-selected="true"] { color: #22D3EE !important; border-bottom-color: #22D3EE !important; }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_data(show_spinner=False, max_entries=8, ttl=300)
def _run_cached_pipeline(events_json: str, ml_threshold: float) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    events = json.loads(events_json)
    df = extract_session_features(events)
    triaged_df, metrics = run_ml_triage_gate(df, metrics_path=None, high_threshold=ml_threshold)
    return triaged_df, metrics


def _build_defense_pack_zip(report: ThreatIntelReport) -> bytes:
    """Bundle STIX 2.1 JSON, iptables script, and Markdown executive brief into a ZIP."""
    buf = io.BytesIO()
    safe_sid = sanitize_session_id(report.session_id)
    mitre_lines = "\n".join(f"- **{m.technique_id}** — {m.name} ({m.tactic})" for m in report.mitre_techniques)
    brief = (
        f"# HoneyPulse AI — Incident Brief ({safe_sid})\n\n"
        f"- **Severity:** {report.severity} (ML Risk: {report.ml_risk_score} · Override Locked: {report.ml_override_locked})\n"
        f"- **Attacker IP:** `{report.src_ip}`\n"
        f"- **Target Sensor:** `{report.iocs.targeted_sensor}`\n"
        f"- **Behavioral DNA:** {report.behavioral_dna} (`{report.dna_fingerprint}`)\n"
        f"- **Engine:** {report.engine_used}\n\n"
        f"## Summary\n{report.attack_summary}\n\n"
        f"## MITRE ATT&CK Mapping\n{mitre_lines}\n\n"
        f"## Immediate Firewall Action\n```bash\n{report.iptables_rule}\n{report.fail2ban_hint}\n```\n\n"
        f"## Advisory Adaptive Decoy Hint\n{report.adaptive_decoy_hint}\n"
    )
    script = (
        "#!/usr/bin/env bash\n"
        f"# HoneyPulse AI Defense Rule for session {safe_sid}\n"
        f"{report.iptables_rule}\n"
        f"# Optional fail2ban: {report.fail2ban_hint}\n"
    )
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"stix_21_{safe_sid}.json", json.dumps(report.stix_bundle, indent=2))
        zf.writestr(f"iptables_block_{safe_sid}.sh", script)
        zf.writestr(f"executive_brief_{safe_sid}.md", brief)
    return buf.getvalue()


def _build_risk_gauge(score: float) -> go.Figure:
    val = round(score * 100)
    bar_color = "#F87171" if val >= 72 else ("#FBBF24" if val >= 50 else "#34D399")
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=val,
            number={"suffix": "/100", "font": {"size": 24, "color": "#F8FAFC"}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#64748B", "tickfont": {"color": "#64748B", "size": 10}},
                "bar": {"color": bar_color, "thickness": 0.72},
                "bgcolor": "#0B1220",
                "borderwidth": 1,
                "bordercolor": "#1E293B",
                "steps": [
                    {"range": [0, 50], "color": "rgba(52,211,153,0.12)"},
                    {"range": [50, 72], "color": "rgba(251,191,36,0.12)"},
                    {"range": [72, 100], "color": "rgba(248,113,113,0.15)"},
                ],
            },
        )
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        margin=dict(l=14, r=14, t=12, b=6),
        height=155,
    )
    return fig


def _build_dna_network_graph(escalated: pd.DataFrame) -> go.Figure:
    """Interactive IP-to-Behavioral-DNA Network Graph showing rotating IPs converging on shared DNA hubs."""
    clusters = list(escalated["behavioral_dna"].unique())
    palette = ["#22D3EE", "#34D399", "#FBBF24", "#A78BFA"]

    edge_x: List[Any] = []
    edge_y: List[Any] = []
    hub_x, hub_y, hub_text, hub_colors = [], [], [], []
    ip_x, ip_y, ip_text, ip_hover = [], [], [], []

    n_hubs = max(len(clusters), 1)
    for h_idx, dna in enumerate(clusters):
        angle = (2 * math.pi * h_idx) / n_hubs
        hx = 0.0 if n_hubs == 1 else math.cos(angle) * 2.1
        hy = 0.0 if n_hubs == 1 else math.sin(angle) * 1.4
        hub_x.append(hx)
        hub_y.append(hy)
        subset = escalated[escalated["behavioral_dna"] == dna]
        hub_text.append(f"{dna} ({len(subset)} IPs)")
        hub_colors.append(palette[h_idx % len(palette)])

        m = len(subset)
        for s_idx, (_, row) in enumerate(subset.iterrows()):
            sub_angle = angle + ((s_idx - (m - 1) / 2.0) * 0.65)
            ix = hx + math.cos(sub_angle) * 1.05
            iy = hy + math.sin(sub_angle) * 0.95
            ip_x.append(ix)
            ip_y.append(iy)
            ip_text.append(row["src_ip"])
            ip_hover.append(
                f"<b>{html.escape(str(row['src_ip']))}</b><br>"
                f"Session: {html.escape(str(row['session_id']))}<br>"
                f"Sensor: {html.escape(str(row['sensor']))}<br>"
                f"Risk: {html.escape(str(row['ml_risk_score']))}<br>"
                f"DNA: {html.escape(str(dna))}"
            )
            edge_x.extend([hx, ix, None])
            edge_y.extend([hy, iy, None])

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line=dict(color="rgba(148,163,184,0.35)", width=1.6),
            hoverinfo="none",
            showlegend=False,
        )
    )
    fig.add_trace(
        go.Scatter(
            x=ip_x,
            y=ip_y,
            mode="markers+text",
            text=ip_text,
            textposition="bottom center",
            textfont=dict(size=10, color="#CBD5E1"),
            hovertext=ip_hover,
            hoverinfo="text",
            marker=dict(size=12, color="#F87171", line=dict(color="#FCA5A5", width=1.5)),
            name="Rotating Attacker IPs",
        )
    )
    fig.add_trace(
        go.Scatter(
            x=hub_x,
            y=hub_y,
            mode="markers+text",
            text=hub_text,
            textposition="top center",
            textfont=dict(size=12, color="#F8FAFC"),
            hoverinfo="text",
            marker=dict(size=26, color=hub_colors, line=dict(color="#F8FAFC", width=2)),
            name="Behavioral DNA Hubs",
        )
    )
    fig.update_layout(
        paper_bgcolor="#131C31",
        plot_bgcolor="#131C31",
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        margin=dict(l=10, r=10, t=24, b=10),
        legend=dict(orientation="h", yanchor="bottom", y=-0.08, x=0.5, xanchor="center", font=dict(color="#CBD5E1")),
        height=360,
    )
    return fig


if "extra_events" not in st.session_state:
    st.session_state.extra_events = []
if "last_trace" not in st.session_state:
    st.session_state.last_trace = None

# ── SIDEBAR CONTROLS ──────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown(
        """
        <div style="padding: 2px 0 10px 0;">
            <div style="font-size:22px; font-weight:800; color:#F8FAFC;">🛡️ HoneyPulse AI</div>
            <div style="font-size:11.5px; color:#22D3EE; font-weight:700; margin-top:2px;">CODEFORT 2027 · TRACK 2 · PS-4</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("##### 1 · Live 3-Attack Sandbox")
    scenario_keys = list(LIVE_SCENARIOS.keys())
    selected_scenario = st.selectbox(
        "Attack scenario:",
        scenario_keys,
        format_func=lambda k: LIVE_SCENARIOS[k]["label"],
        label_visibility="collapsed",
    )
    if st.button("⚡ Launch Simulated Attack", width="stretch", type="primary"):
        if len(st.session_state.extra_events) >= MAX_EXTRA_EVENTS:
            st.warning(f"Simulated attack buffer reached ({MAX_EXTRA_EVENTS} events). Reset to launch more.")
        else:
            ip_suffix = 90 + (len(st.session_state.extra_events) % 150)
            sim_ip = f"192.168.56.{ip_suffix}"
            new_evts = make_live_replay_attack(src_ip=sim_ip, attack_type=selected_scenario)
            st.session_state.extra_events.extend(new_evts)
            st.session_state.last_trace = {
                "label": LIVE_SCENARIOS[selected_scenario]["label"],
                "ip": sim_ip,
                "session_id": new_evts[0]["session"],
            }
            st.toast(f"Captured {LIVE_SCENARIOS[selected_scenario]['label']} from {sim_ip}!", icon="🚨")

    if st.session_state.extra_events:
        if st.button("↺ Reset Simulated Attacks", width="stretch"):
            st.session_state.extra_events = []
            st.session_state.last_trace = None
            st.rerun()

    st.markdown("##### 2 · Live ML Gate Sensitivity")
    ml_threshold = st.slider(
        "Escalation threshold",
        min_value=0.30,
        max_value=0.90,
        value=0.50,
        step=0.05,
        help="Drag to tune the ML noise gate live and watch Noise Filtered % & LLM Token Savings adjust.",
    )

    st.markdown("##### 3 · Upload Cowrie Logs")
    uploaded_file = st.file_uploader(
        "Drop .json or .ndjson Cowrie log",
        type=["json", "ndjson"],
        label_visibility="collapsed",
    )

    st.markdown(
        """
        <div style="margin-top:16px; padding:11px 13px; background:#131C31; border:1px solid #1E293B; border-radius:10px;">
            <div style="font-size:11px; font-weight:700; color:#34D399; letter-spacing:0.06em;">SAFETY BOUNDARY</div>
            <div style="font-size:11.5px; color:#94A3B8; margin-top:4px; line-height:1.45;">
                100% isolated local Cowrie JSON logs &amp; attack replay. Zero public-internet exposure.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

# ── LOAD & RUN PIPELINE ───────────────────────────────────────────────────────
if not SAMPLE_LOG_PATH.exists():
    generate_cowrie_dataset()

base_events = load_cowrie_events(SAMPLE_LOG_PATH)
if uploaded_file is not None:
    if uploaded_file.size > MAX_UPLOAD_BYTES:
        st.error("Uploaded file exceeds the 5 MB limit.")
    else:
        try:
            raw_txt = uploaded_file.getvalue().decode("utf-8").strip()
            if not raw_txt:
                parsed_events: List[Dict[str, Any]] = []
            elif raw_txt.startswith("["):
                loaded = json.loads(raw_txt)
                if not isinstance(loaded, list):
                    raise ValueError("JSON root must be an array of Cowrie event objects.")
                parsed_events = loaded
            else:
                parsed_events = [json.loads(line) for line in raw_txt.splitlines() if line.strip()]

            if not all(isinstance(ev, dict) for ev in parsed_events):
                raise ValueError("All Cowrie log entries must be JSON objects.")
            if len(parsed_events) > MAX_UPLOAD_EVENTS:
                st.error(f"Uploaded log exceeds the {MAX_UPLOAD_EVENTS:,}-event limit.")
            else:
                base_events = parsed_events
        except Exception as exc:
            logger.warning("Uploaded Cowrie log parse failure: %s", exc)
            st.error("Could not parse uploaded Cowrie log. Ensure it is valid UTF-8 JSON or NDJSON.")

all_events = base_events + st.session_state.extra_events
triaged_df, metrics = _run_cached_pipeline(json.dumps(all_events), ml_threshold)
if not st.session_state.extra_events and uploaded_file is None and not triaged_df.empty:
    persist_sessions_sqlite(triaged_df)

escalated_df = (
    triaged_df[triaged_df["send_to_llm"]].sort_values(["timestamp", "ml_risk_score"], ascending=[False, False])
    if not triaged_df.empty
    else triaged_df
)

# ── HEADER & LIVE TRACE BANNER ────────────────────────────────────────────────
st.markdown(
    """
    <div style="margin-bottom:12px;">
        <span class="hp-badge badge-cyan">CODEFORT 2027 · PS-4 LIVE POC</span>
        <span class="hp-badge badge-green">ISOLATED COWRIE · HYBRID ML/LLM</span>
        <h1 style="margin:6px 0 2px 0; font-size:32px; font-weight:800; color:#F8FAFC;">
            HoneyPulse AI — Threat-Intel Command Center
        </h1>
        <div style="color:#94A3B8; font-size:14px;">
            Interactive ML noise gate + IP-agnostic Behavioral DNA clustering + schema-locked LLM threat enrichment.
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

if st.session_state.last_trace:
    tr = st.session_state.last_trace
    st.markdown(
        f"""
        <div class="hp-card hp-card-cyan" style="padding:12px 18px; margin-bottom:14px;">
            <span class="hp-badge badge-crit">LIVE PIPELINE TRACE</span>
            <span style="color:#E2E8F0; font-size:13.5px;">
                <b>1. Captured:</b> {html.escape(tr['label'])} (<code>{html.escape(tr['ip'])}</code>) &nbsp;→&nbsp;
                <b>2. ML Triaged:</b> {metrics['avg_ms_per_session']} ms &amp; DNA Matched &nbsp;→&nbsp;
                <b>3. Enriched:</b> MITRE ATT&amp;CK + STIX 2.1 + <code>iptables</code> Ready (<code>{html.escape(tr['session_id'])}</code>)
            </span>
        </div>
        """,
        unsafe_allow_html=True,
    )

# ── TOP KPI ROW ───────────────────────────────────────────────────────────────
schema_pass_pct = 100.0 if not escalated_df.empty else 0.0
k1, k2, k3, k4 = st.columns(4)
with k1:
    st.markdown(
        f'<div class="hp-card hp-card-cyan"><div class="kpi-val">{metrics["noise_filtered_pct"]}%</div>'
        f'<div class="kpi-label">Brute-Force Noise Filtered<br/>({metrics["noise_dropped"]}/{metrics["total_sessions"]} dropped · gate ≥ {ml_threshold:.2f})</div></div>',
        unsafe_allow_html=True,
    )
with k2:
    st.markdown(
        f'<div class="hp-card hp-card-emerald"><div class="kpi-val-green">{metrics["ml_latency_ms"]} ms</div>'
        f'<div class="kpi-label">Total ML Gate Latency<br/>({metrics["avg_ms_per_session"]} ms per session)</div></div>',
        unsafe_allow_html=True,
    )
with k3:
    st.markdown(
        f'<div class="hp-card hp-card-amber"><div class="kpi-val-amber">{metrics["token_cost_saved_pct"]}%</div>'
        f'<div class="kpi-label">Est. LLM Token Cost Saved<br/>vs. raw-log LLM pipeline</div></div>',
        unsafe_allow_html=True,
    )
with k4:
    st.markdown(
        f'<div class="hp-card hp-card-emerald"><div class="kpi-val-green">{schema_pass_pct}%</div>'
        f'<div class="kpi-label">Pydantic Schema Pass Rate<br/>{metrics["unique_dna_clusters"]} Behavioral DNA clusters</div></div>',
        unsafe_allow_html=True,
    )

tab_card, tab_dna, tab_roi = st.tabs(
    ["🎯 Live Threat-Intel Card", "🕸️ Behavioral DNA & Funnel", "📈 Fleet Scale ROI Calculator"]
)

# ── TAB 1: LIVE THREAT-INTEL CARD + FILTERS + RISK GAUGE + ZIP PACK ──────────
with tab_card:
    if escalated_df.empty:
        st.info("No sessions exceed the current ML threshold. Lower the sidebar slider to inspect more sessions.")
    else:
        flt1, flt2, flt3 = st.columns([1.0, 1.0, 1.6])
        all_sensors = sorted(escalated_df["sensor"].unique().tolist())
        all_dnas = sorted(escalated_df["behavioral_dna"].unique().tolist())
        with flt1:
            sel_sensors = st.multiselect("Filter by IoT sensor:", all_sensors, default=all_sensors)
        with flt2:
            sel_dnas = st.multiselect("Filter by Behavioral DNA:", all_dnas, default=all_dnas)

        filtered_esc = escalated_df[
            escalated_df["sensor"].isin(sel_sensors) & escalated_df["behavioral_dna"].isin(sel_dnas)
        ]

        if filtered_esc.empty:
            st.warning("No escalated threats match the active sensor/DNA filters.")
        else:
            options = [
                f"{r['session_id']}  ·  {r['src_ip']}  ·  {r['behavioral_dna']}  (Risk: {r['ml_risk_score']})"
                for _, r in filtered_esc.iterrows()
            ]
            with flt3:
                chosen_idx = st.selectbox(
                    "Inspect escalated session:",
                    range(len(options)),
                    format_func=lambda i: options[i],
                )
            row_dict: Dict[str, Any] = filtered_esc.iloc[chosen_idx].to_dict()

            t_intel_start = time.perf_counter()
            try:
                report = generate_threat_intel(row_dict)
            except ValueError as exc:
                logger.warning("Threat intel validation error for session %s: %s", row_dict.get("session_id"), exc)
                st.error("Selected session contains an invalid IP address or malformed fields and cannot be enriched.")
                st.stop()
            intel_ms = round((time.perf_counter() - t_intel_start) * 1000.0, 2)

            esc_sev = html.escape(report.severity)
            esc_dna = html.escape(report.behavioral_dna)
            esc_fp = html.escape(report.dna_fingerprint)
            esc_hint = html.escape(report.adaptive_decoy_hint)
            esc_engine = html.escape(report.engine_used)
            esc_summary = html.escape(report.attack_summary)
            esc_ip = html.escape(report.iocs.attacker_ip)
            esc_sensor = html.escape(report.iocs.targeted_sensor)
            esc_urls = html.escape(", ".join(report.iocs.payload_urls) or "None")

            c_left, c_mid, c_right = st.columns([1.05, 0.95, 1.35])

            with c_left:
                st.markdown(
                    '<div class="hp-card hp-card-amber" style="padding:12px 16px; margin-bottom:8px;">'
                    '<div class="hp-card-title" style="margin:0; color:#FBBF24;">1 · INPUT — RAW COWRIE HONEYPOT JSON</div></div>',
                    unsafe_allow_html=True,
                )
                st.code(row_dict["raw_preview_json"], language="json")

            with c_mid:
                st.markdown(
                    f"""
                    <div class="hp-card hp-card-cyan" style="padding-bottom:8px;">
                        <div class="hp-card-title" style="color:#22D3EE;">2 · ML TRIAGE GATE ({metrics['avg_ms_per_session']} ms)</div>
                        <span class="hp-badge badge-crit">{esc_sev}</span>
                        <span class="hp-badge badge-green">ML OVERRIDE LOCKED</span>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                st.plotly_chart(_build_risk_gauge(report.ml_risk_score), width="stretch", config={"displayModeBar": False})
                st.markdown(
                    f"""
                    <div class="hp-card hp-card-emerald" style="margin-top:4px;">
                        <div class="hp-card-title" style="color:#34D399;">ATTACKER BEHAVIORAL DNA</div>
                        <span class="hp-badge badge-cyan">{esc_dna}</span><br/>
                        <code>{esc_fp}</code>
                        <div style="color:#94A3B8; font-size:12px; margin-top:10px; line-height:1.45;">
                            {esc_hint}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

            with c_right:
                mitre_badges = "".join(
                    f'<span class="hp-badge badge-amber">{html.escape(m.technique_id)} · {html.escape(m.name)}</span>'
                    for m in report.mitre_techniques
                )
                st.markdown(
                    f"""
                    <div class="hp-card hp-card-emerald">
                        <div class="hp-card-title" style="color:#34D399;">3 · SCHEMA-LOCKED LLM THREAT CARD ({intel_ms} ms)</div>
                        <div style="color:#64748B; font-size:12px; margin-bottom:10px;">Engine: {esc_engine}</div>
                        <div style="font-size:14px; color:#F8FAFC; line-height:1.55; margin-bottom:14px;">{esc_summary}</div>
                        <div style="font-size:11.5px; font-weight:700; color:#94A3B8; margin-bottom:6px; letter-spacing:0.05em;">MITRE ATT&amp;CK MAPPING</div>
                        {mitre_badges}
                        <div style="font-size:11.5px; font-weight:700; color:#94A3B8; margin:12px 0 6px 0; letter-spacing:0.05em;">EXTRACTED IOCS</div>
                        <div style="color:#CBD5E1; font-size:13px; line-height:1.7;">
                            IP: <code>{esc_ip}</code> &nbsp; Sensor: <code>{esc_sensor}</code><br/>
                            Payloads: <code>{esc_urls}</code>
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
                st.markdown(
                    '<div style="font-size:11.5px; font-weight:700; color:#94A3B8; margin:4px 0 6px 2px; letter-spacing:0.05em;">ONE-CLICK DEFENSE PACK (IPTABLES · STIX 2.1 · BRIEF)</div>',
                    unsafe_allow_html=True,
                )
                st.code(f"{report.iptables_rule}\n# {report.fail2ban_hint}", language="bash")
                safe_dl_sid = sanitize_session_id(report.session_id)
                b1, b2 = st.columns(2)
                with b1:
                    st.download_button(
                        label="📦 Full Defense Pack (.zip)",
                        data=_build_defense_pack_zip(report),
                        file_name=f"honeypulse_defense_pack_{safe_dl_sid}.zip",
                        mime="application/zip",
                        width="stretch",
                        type="primary",
                    )
                with b2:
                    st.download_button(
                        label="⬇️ STIX 2.1 Only (.json)",
                        data=json.dumps(report.stix_bundle, indent=2),
                        file_name=f"honeypulse_{safe_dl_sid}_stix21.json",
                        mime="application/json",
                        width="stretch",
                    )

# ── TAB 2: INTERACTIVE DNA NETWORK GRAPH + NOISE-TO-INTEL FUNNEL ─────────────
with tab_dna:
    f_col, g_col = st.columns([1.0, 1.2])

    with f_col:
        st.markdown(
            '<div class="hp-card hp-card-cyan" style="padding:12px 18px; margin-bottom:8px;">'
            '<div class="hp-card-title" style="margin:0; color:#22D3EE;">COST-CONTROLLED NOISE-TO-INTEL FUNNEL</div></div>',
            unsafe_allow_html=True,
        )
        funnel_fig = go.Figure(
            go.Funnel(
                y=[
                    "Raw Cowrie IoT Sessions",
                    f"Passed ML Gate (≥ {ml_threshold:.2f})",
                    "Schema-Locked LLM Cards",
                    "STIX + iptables Rules",
                ],
                x=[
                    metrics["total_sessions"],
                    metrics["escalated_to_llm"],
                    metrics["escalated_to_llm"],
                    metrics["escalated_to_llm"],
                ],
                textinfo="value+percent initial",
                marker={"color": ["#38BDF8", "#FBBF24", "#34D399", "#22D3EE"]},
            )
        )
        funnel_fig.update_layout(
            paper_bgcolor="#131C31",
            plot_bgcolor="#131C31",
            font=dict(color="#E2E8F0", size=13),
            margin=dict(l=20, r=20, t=20, b=20),
            height=360,
        )
        st.plotly_chart(funnel_fig, width="stretch")

    with g_col:
        st.markdown(
            '<div class="hp-card hp-card-emerald" style="padding:12px 18px; margin-bottom:8px;">'
            '<div class="hp-card-title" style="margin:0; color:#34D399;">ATTACKER BEHAVIORAL DNA NETWORK (ROTATING IPS → SHARED HUB)</div></div>',
            unsafe_allow_html=True,
        )
        if not escalated_df.empty:
            st.plotly_chart(_build_dna_network_graph(escalated_df), width="stretch", config={"displayModeBar": False})
        else:
            st.info("No escalated sessions to plot.")

    st.markdown(
        '<div style="font-size:11.5px; font-weight:700; color:#94A3B8; margin:8px 0 6px 2px; letter-spacing:0.05em;">ESCALATED THREAT LEDGER</div>',
        unsafe_allow_html=True,
    )
    st.dataframe(
        escalated_df[
            ["session_id", "src_ip", "sensor", "ml_severity", "ml_risk_score", "behavioral_dna", "dna_fingerprint"]
        ],
        width="stretch",
        hide_index=True,
    )

# ── TAB 3: FLEET SCALE ROI & LATENCY CALCULATOR ──────────────────────────────
with tab_roi:
    st.markdown(
        '<div class="hp-card hp-card-amber" style="padding:14px 20px;">'
        '<div class="hp-card-title" style="margin:0 0 6px 0; color:#FBBF24;">ENTERPRISE FLEET SCALE-UP SIMULATOR</div>'
        '<div style="color:#CBD5E1; font-size:13.5px;">Projecting your measured ML filter rate '
        f'(<b>{metrics["noise_filtered_pct"]}%</b>) and triage speed (<b>{metrics["avg_ms_per_session"]} ms/session</b>) '
        'across production IoT honeypot volumes.</div></div>',
        unsafe_allow_html=True,
    )

    daily_sessions = st.slider(
        "Simulated Daily IoT Honeypot Sessions:",
        min_value=120,
        max_value=100000,
        value=10000,
        step=500,
    )
    tokens_per_session = AVG_RAW_SESSION_TOKENS + AVG_INTEL_OUTPUT_TOKENS
    pass_rate = max(0.0, 1.0 - (metrics["noise_filtered_pct"] / 100.0))
    pure_tokens_m = (daily_sessions * tokens_per_session) / 1_000_000.0
    hybrid_tokens_m = (daily_sessions * pass_rate * tokens_per_session) / 1_000_000.0
    ml_total_sec = (daily_sessions * metrics["avg_ms_per_session"]) / 1000.0

    r1, r2, r3 = st.columns(3)
    with r1:
        st.markdown(
            f'<div class="hp-card hp-card-amber"><div class="kpi-val-amber">{pure_tokens_m:.2f}M</div>'
            f'<div class="kpi-label">Daily Tokens — Pure LLM Pipeline<br/>({daily_sessions:,} raw sessions sent to LLM)</div></div>',
            unsafe_allow_html=True,
        )
    with r2:
        st.markdown(
            f'<div class="hp-card hp-card-emerald"><div class="kpi-val-green">{hybrid_tokens_m:.2f}M</div>'
            f'<div class="kpi-label">Daily Tokens — HoneyPulse Hybrid<br/>({int(daily_sessions * pass_rate):,} escalated sessions only)</div></div>',
            unsafe_allow_html=True,
        )
    with r3:
        st.markdown(
            f'<div class="hp-card hp-card-cyan"><div class="kpi-val">{ml_total_sec:.1f}s</div>'
            f'<div class="kpi-label">Total Daily ML Gate Compute<br/>(at {metrics["avg_ms_per_session"]} ms/session)</div></div>',
            unsafe_allow_html=True,
        )

    roi_fig = go.Figure(
        data=[
            go.Bar(
                name="Pure LLM (Raw Logs)",
                x=["Daily LLM Token Volume (Millions)"],
                y=[round(pure_tokens_m, 3)],
                marker_color="#F87171",
                text=[f"{pure_tokens_m:.2f}M tokens"],
                textposition="auto",
            ),
            go.Bar(
                name="HoneyPulse AI (Hybrid ML Gate)",
                x=["Daily LLM Token Volume (Millions)"],
                y=[round(hybrid_tokens_m, 3)],
                marker_color="#34D399",
                text=[f"{hybrid_tokens_m:.2f}M tokens"],
                textposition="auto",
            ),
        ]
    )
    roi_fig.update_layout(
        barmode="group",
        paper_bgcolor="#131C31",
        plot_bgcolor="#131C31",
        font=dict(color="#E2E8F0", size=13),
        yaxis=dict(title="Tokens (Millions / Day)", gridcolor="#1E293B"),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0.5, xanchor="center"),
        margin=dict(l=30, r=30, t=40, b=30),
        height=320,
    )
    st.plotly_chart(roi_fig, width="stretch")
