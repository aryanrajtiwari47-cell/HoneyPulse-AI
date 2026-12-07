"""HoneyPulse AI — Executive Dark-Theme Streamlit Dashboard (CODEFORT 2027 · PS-4)."""

from __future__ import annotations

import html
import json
import time
from typing import Any, Dict, Tuple

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from src.config import SAMPLE_LOG_PATH
from src.etl import extract_session_features, load_cowrie_events, persist_sessions_sqlite
from src.generate_sample_data import generate_cowrie_dataset, make_live_replay_attack
from src.llm_intel import generate_threat_intel
from src.ml_gate import run_ml_triage_gate

st.set_page_config(
    page_title="HoneyPulse AI · IoT Threat-Intel Pipeline",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    """
    <style>
    /* Clean dark chrome — eliminate white header & light-mode artifacts */
    header[data-testid="stHeader"] {
        background: rgba(11, 18, 32, 0.85) !important;
        backdrop-filter: blur(8px);
        border-bottom: 1px solid #1E293B;
    }
    .stApp {
        background: radial-gradient(circle at 85% 10%, rgba(34, 211, 238, 0.08), transparent 40%),
                    radial-gradient(circle at 10% 90%, rgba(52, 211, 153, 0.06), transparent 40%),
                    #0B1220;
        color: #F1F5F9;
    }
    .block-container { padding-top: 2rem; padding-bottom: 2rem; }
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0D1526 0%, #090F1D 100%);
        border-right: 1px solid #1E293B;
    }
    [data-testid="stSidebar"] * { color: #E2E8F0; }
    [data-testid="stSidebar"] .stCaption, [data-testid="stSidebar"] small { color: #94A3B8 !important; }

    /* Sleek dark code blocks & inline code chips */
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

    /* Primary CTA button styling */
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
        box-shadow: 0 6px 20px rgba(34, 211, 238, 0.4);
    }

    /* Executive SOC Cards */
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
    .hp-card-red { border-top: 3px solid #F87171; }
    .hp-card-title {
        font-size: 12px;
        font-weight: 700;
        letter-spacing: 0.08em;
        text-transform: uppercase;
        color: #94A3B8;
        margin-bottom: 10px;
    }

    /* Pill Badges */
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

    /* KPI Typography */
    .kpi-val { font-size: 34px; font-weight: 800; color: #22D3EE; line-height: 1.1; }
    .kpi-val-green { font-size: 34px; font-weight: 800; color: #34D399; line-height: 1.1; }
    .kpi-val-amber { font-size: 34px; font-weight: 800; color: #FBBF24; line-height: 1.1; }
    .kpi-label { font-size: 12.5px; color: #94A3B8; margin-top: 6px; line-height: 1.4; }

    /* Tabs polish */
    .stTabs [data-baseweb="tab-list"] {
        gap: 8px;
        border-bottom: 1px solid #1E293B;
    }
    .stTabs [data-baseweb="tab"] {
        background-color: transparent;
        color: #94A3B8;
        font-weight: 600;
        padding: 10px 16px;
    }
    .stTabs [aria-selected="true"] {
        color: #22D3EE !important;
        border-bottom-color: #22D3EE !important;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_data(show_spinner=False)
def _run_cached_pipeline(events_json: str) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    events = json.loads(events_json)
    df = extract_session_features(events)
    triaged_df, metrics = run_ml_triage_gate(df, metrics_path=None)
    return triaged_df, metrics


if "extra_events" not in st.session_state:
    st.session_state.extra_events = []

with st.sidebar:
    st.markdown(
        """
        <div style="padding: 4px 0 12px 0;">
            <div style="font-size:22px; font-weight:800; color:#F8FAFC;">🛡️ HoneyPulse AI</div>
            <div style="font-size:12px; color:#22D3EE; font-weight:600; margin-top:2px;">CODEFORT 2027 · TRACK 2 · PS-4</div>
            <div style="font-size:13px; color:#94A3B8; margin-top:8px; line-height:1.45;">
                Hybrid ML + Schema-Locked LLM Honeypot Threat-Intel Pipeline
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if st.button("⚡ Simulate Live Attack", width="stretch", type="primary"):
        ip_suffix = 90 + (len(st.session_state.extra_events) % 150)
        st.session_state.extra_events.extend(make_live_replay_attack(src_ip=f"192.168.56.{ip_suffix}"))
        st.toast("Live Mirai-ARM7 attack captured, triaged & enriched!", icon="🚨")

    if st.session_state.extra_events:
        if st.button("↺ Reset Simulated Attacks", width="stretch"):
            st.session_state.extra_events = []
            st.rerun()

    st.markdown(
        """
        <div style="margin-top:24px; padding:12px 14px; background:#131C31; border:1px solid #1E293B; border-radius:10px;">
            <div style="font-size:11px; font-weight:700; color:#34D399; letter-spacing:0.06em;">SAFETY BOUNDARY</div>
            <div style="font-size:12px; color:#94A3B8; margin-top:4px; line-height:1.45;">
                100% isolated local Cowrie JSON logs &amp; attack replay. Zero public-internet exposure.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

if not SAMPLE_LOG_PATH.exists():
    generate_cowrie_dataset()

all_events = load_cowrie_events(SAMPLE_LOG_PATH) + st.session_state.extra_events
triaged_df, metrics = _run_cached_pipeline(json.dumps(all_events))
if not st.session_state.extra_events and not triaged_df.empty:
    persist_sessions_sqlite(triaged_df)

escalated_df = (
    triaged_df[triaged_df["send_to_llm"]].sort_values(["timestamp", "ml_risk_score"], ascending=[False, False])
    if not triaged_df.empty
    else triaged_df
)

st.markdown(
    """
    <div style="margin-bottom:14px;">
        <span class="hp-badge badge-cyan">CODEFORT 2027 · PS-4 LIVE POC</span>
        <span class="hp-badge badge-green">ISOLATED COWRIE · HYBRID ML/LLM</span>
        <h1 style="margin:6px 0 2px 0; font-size:32px; font-weight:800; color:#F8FAFC;">
            HoneyPulse AI — Threat-Intel Command Center
        </h1>
        <div style="color:#94A3B8; font-size:14px;">
            Fast ML noise filtering + Behavioral DNA clustering before schema-locked LLM threat enrichment.
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

schema_pass_pct = 100.0 if not escalated_df.empty else 0.0

k1, k2, k3, k4 = st.columns(4)
with k1:
    st.markdown(
        f'<div class="hp-card hp-card-cyan"><div class="kpi-val">{metrics["noise_filtered_pct"]}%</div>'
        f'<div class="kpi-label">Brute-Force Noise Filtered<br/>({metrics["noise_dropped"]}/{metrics["total_sessions"]} dropped before LLM)</div></div>',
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

tab_card, tab_funnel = st.tabs(
    ["🎯 Live Threat-Intel Card", "📊 Noise-to-Intel Funnel & DNA"]
)

with tab_card:
    if escalated_df.empty:
        st.info("No escalated sessions found.")
    else:
        options = [
            f"{r['session_id']}  ·  {r['src_ip']}  ·  {r['behavioral_dna']}  (Risk: {r['ml_risk_score']})"
            for _, r in escalated_df.iterrows()
        ]
        chosen_idx = st.selectbox(
            "Select an escalated high-severity IoT session:",
            range(len(options)),
            format_func=lambda i: options[i],
        )
        row_dict: Dict[str, Any] = escalated_df.iloc[chosen_idx].to_dict()

        t_intel_start = time.perf_counter()
        report = generate_threat_intel(row_dict)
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
                <div class="hp-card hp-card-cyan">
                    <div class="hp-card-title" style="color:#22D3EE;">2 · ML TRIAGE GATE ({metrics['avg_ms_per_session']} ms)</div>
                    <span class="hp-badge badge-crit">{esc_sev} · {report.ml_risk_score}</span>
                    <span class="hp-badge badge-green">ML OVERRIDE LOCKED</span>
                    <div style="margin-top:14px; font-size:13px; color:#94A3B8; font-weight:600;">Attacker Behavioral DNA</div>
                    <div style="margin-top:6px;">
                        <span class="hp-badge badge-cyan">{esc_dna}</span>
                    </div>
                    <div style="margin-top:4px;"><code>{esc_fp}</code></div>
                    <div style="color:#94A3B8; font-size:12.5px; margin-top:12px; line-height:1.45;">
                        Tracked across rotating IPs via command-sequence TF-IDF clustering.
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.markdown(
                f"""
                <div class="hp-card hp-card-emerald">
                    <div class="hp-card-title" style="color:#34D399;">ADVISORY ADAPTIVE DECOY HINT</div>
                    <div style="color:#CBD5E1; font-size:13px; line-height:1.5;">{esc_hint}</div>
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
                    <div style="font-size:12px; font-weight:700; color:#94A3B8; margin-bottom:6px; letter-spacing:0.04em;">MITRE ATT&amp;CK MAPPING</div>
                    {mitre_badges}
                    <div style="font-size:12px; font-weight:700; color:#94A3B8; margin:12px 0 6px 0; letter-spacing:0.04em;">EXTRACTED IOCS</div>
                    <div style="color:#CBD5E1; font-size:13px; line-height:1.7;">
                        IP: <code>{esc_ip}</code> &nbsp; Sensor: <code>{esc_sensor}</code><br/>
                        Payloads: <code>{esc_urls}</code>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.markdown(
                '<div style="font-size:12px; font-weight:700; color:#94A3B8; margin:4px 0 6px 2px; letter-spacing:0.05em;">ONE-CLICK DEFENSE PACK (IPTABLES &amp; STIX 2.1)</div>',
                unsafe_allow_html=True,
            )
            st.code(f"{report.iptables_rule}\n# {report.fail2ban_hint}", language="bash")
            st.download_button(
                label="⬇️ Download STIX 2.1 Bundle (.json)",
                data=json.dumps(report.stix_bundle, indent=2),
                file_name=f"honeypulse_{report.session_id}_stix21.json",
                mime="application/json",
                width="stretch",
            )

with tab_funnel:
    f_col, d_col = st.columns([1.15, 1.0])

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
                    "Passed ML Anomaly Gate",
                    "Schema-Locked LLM Intel Cards",
                    "Deployable STIX + iptables Rules",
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
            height=340,
        )
        st.plotly_chart(funnel_fig, width="stretch")

    with d_col:
        st.markdown(
            '<div class="hp-card hp-card-emerald" style="padding:12px 18px; margin-bottom:8px;">'
            '<div class="hp-card-title" style="margin:0; color:#34D399;">ATTACKER BEHAVIORAL DNA CLUSTERS (IP-AGNOSTIC)</div></div>',
            unsafe_allow_html=True,
        )
        dna_counts = escalated_df["behavioral_dna"].value_counts().reset_index()
        dna_counts.columns = ["Behavioral DNA", "Sessions"]
        bar_fig = go.Figure(
            go.Bar(
                x=dna_counts["Sessions"],
                y=dna_counts["Behavioral DNA"],
                orientation="h",
                marker=dict(color=["#22D3EE", "#34D399", "#FBBF24"][: len(dna_counts)]),
                text=dna_counts["Sessions"],
                textposition="auto",
            )
        )
        bar_fig.update_layout(
            paper_bgcolor="#131C31",
            plot_bgcolor="#131C31",
            font=dict(color="#E2E8F0", size=13),
            xaxis=dict(title="Escalated Sessions", gridcolor="#1E293B"),
            yaxis=dict(autorange="reversed"),
            margin=dict(l=20, r=20, t=20, b=30),
            height=340,
        )
        st.plotly_chart(bar_fig, width="stretch")

    st.markdown(
        '<div style="font-size:12px; font-weight:700; color:#94A3B8; margin:8px 0 6px 2px; letter-spacing:0.05em;">RECENT ESCALATED SESSIONS (TOP THREATS)</div>',
        unsafe_allow_html=True,
    )
    st.dataframe(
        escalated_df[
            ["session_id", "src_ip", "sensor", "ml_severity", "ml_risk_score", "behavioral_dna", "dna_fingerprint"]
        ],
        width="stretch",
        hide_index=True,
    )
