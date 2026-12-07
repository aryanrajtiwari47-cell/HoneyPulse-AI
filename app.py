"""HoneyPulse AI — Executive Dark-Theme Streamlit Dashboard (CODEFORT 2027 · PS-4)."""

from __future__ import annotations

import json
import time
from typing import Any, Dict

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

# Sleek dark navy theme matching the HoneyPulse AI CODEFORT 2027 slide deck
st.markdown(
    """
    <style>
    .stApp { background-color: #0B1220; color: #F1F5F9; }
    [data-testid="stSidebar"] { background-color: #0F172A; border-right: 1px solid #1E293B; }
    .hp-card {
        background: #131C31;
        border: 1px solid #1E293B;
        border-radius: 12px;
        padding: 16px 20px;
        margin-bottom: 12px;
    }
    .hp-card-cyan { border-top: 3px solid #22D3EE; }
    .hp-card-emerald { border-top: 3px solid #34D399; }
    .hp-card-amber { border-top: 3px solid #FBBF24; }
    .hp-card-red { border-top: 3px solid #F87171; }
    .hp-badge {
        display: inline-block;
        padding: 3px 10px;
        border-radius: 999px;
        font-size: 12px;
        font-weight: 600;
        margin-right: 6px;
        margin-bottom: 4px;
    }
    .badge-crit { background: rgba(248,113,113,0.18); color: #FCA5A5; border: 1px solid #F87171; }
    .badge-cyan { background: rgba(34,211,238,0.15); color: #67E8F9; border: 1px solid #22D3EE; }
    .badge-green { background: rgba(52,211,153,0.15); color: #6EE7B7; border: 1px solid #34D399; }
    .badge-amber { background: rgba(251,191,36,0.15); color: #FDE68A; border: 1px solid #FBBF24; }
    .kpi-val { font-size: 32px; font-weight: 800; color: #22D3EE; line-height: 1.1; }
    .kpi-val-green { font-size: 32px; font-weight: 800; color: #34D399; line-height: 1.1; }
    .kpi-val-amber { font-size: 32px; font-weight: 800; color: #FBBF24; line-height: 1.1; }
    .kpi-label { font-size: 13px; color: #94A3B8; margin-top: 4px; }
    </style>
    """,
    unsafe_allow_html=True,
)

# Session state for live attack replay
if "extra_events" not in st.session_state:
    st.session_state.extra_events = []
if "last_replay_ms" not in st.session_state:
    st.session_state.last_replay_ms = None

# Sidebar controls
with st.sidebar:
    st.markdown("### 🛡️ HoneyPulse AI")
    st.caption("CODEFORT 2027 · Track 2 · PS-4")
    st.markdown("**Hybrid ML/LLM Honeypot Pipeline**")

    if st.button("⚡ Simulate Live Mirai Attack", use_container_width=True, type="primary"):
        t_start = time.perf_counter()
        ip_suffix = 90 + (len(st.session_state.extra_events) % 150)
        st.session_state.extra_events.extend(make_live_replay_attack(src_ip=f"192.168.56.{ip_suffix}"))
        st.session_state.last_replay_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        st.toast("Live Mirai-ARM7 attack captured, triaged & enriched!", icon="🚨")

    if st.session_state.extra_events:
        if st.button("Reset Simulated Attacks", use_container_width=True):
            st.session_state.extra_events = []
            st.session_state.last_replay_ms = None
            st.rerun()

    st.markdown("---")
    st.caption("Safety Boundary: 100% isolated local Cowrie JSON logs & replay. Zero public-internet exposure.")

# Run pipeline
if not SAMPLE_LOG_PATH.exists():
    generate_cowrie_dataset()

all_events = load_cowrie_events(SAMPLE_LOG_PATH) + st.session_state.extra_events
session_df = extract_session_features(all_events)
triaged_df, metrics = run_ml_triage_gate(session_df)
persist_sessions_sqlite(triaged_df)

escalated_df = triaged_df[triaged_df["send_to_llm"]].sort_values(
    ["timestamp", "ml_risk_score"], ascending=[False, False]
)

# Header
st.markdown(
    """
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:10px;">
        <div>
            <span class="hp-badge badge-cyan">CODEFORT 2027 · PS-4 LIVE POC</span>
            <span class="hp-badge badge-green">ISOLATED COWRIE + HYBRID ML/LLM</span>
            <h1 style="margin:6px 0 0 0; font-size:34px;">HoneyPulse AI — Threat-Intel Command Center</h1>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)

# Top KPI Row
k1, k2, k3, k4 = st.columns(4)
with k1:
    st.markdown(
        f'<div class="hp-card hp-card-cyan"><div class="kpi-val">{metrics["noise_filtered_pct"]}%</div>'
        f'<div class="kpi-label">Brute-Force Noise Filtered ({metrics["noise_dropped"]}/{metrics["total_sessions"]} dropped before LLM)</div></div>',
        unsafe_allow_html=True,
    )
with k2:
    st.markdown(
        f'<div class="hp-card hp-card-emerald"><div class="kpi-val-green">{metrics["ml_latency_ms"]} ms</div>'
        f'<div class="kpi-label">Total ML Gate Triage Latency ({metrics["avg_ms_per_session"]} ms/session)</div></div>',
        unsafe_allow_html=True,
    )
with k3:
    st.markdown(
        f'<div class="hp-card hp-card-amber"><div class="kpi-val-amber">{metrics["token_cost_saved_pct"]}%</div>'
        f'<div class="kpi-label">LLM Token Cost Saved vs. Raw-Log LLM Pipeline</div></div>',
        unsafe_allow_html=True,
    )
with k4:
    st.markdown(
        f'<div class="hp-card hp-card-emerald"><div class="kpi-val-green">{metrics["pydantic_schema_pass_pct"]}%</div>'
        f'<div class="kpi-label">Pydantic Schema Pass · {metrics["unique_dna_clusters"]} Behavioral DNA Clusters</div></div>',
        unsafe_allow_html=True,
    )

tab_card, tab_funnel = st.tabs(
    ["🎯 Live Threat-Intel Card (Slide 4 Screenshot)", "📊 Noise-to-Intel Funnel & DNA (Slide 6 Screenshot)"]
)

# TAB 1: Threat-Intel Card (Screenshot #1)
with tab_card:
    if escalated_df.empty:
        st.info("No escalated sessions found.")
    else:
        options = [
            f"{r['session_id']}  |  {r['src_ip']}  |  {r['behavioral_dna']}  (Score: {r['ml_risk_score']})"
            for _, r in escalated_df.iterrows()
        ]
        chosen_idx = st.selectbox("Select an escalated high-severity IoT session:", range(len(options)), format_func=lambda i: options[i])
        row_dict: Dict[str, Any] = escalated_df.iloc[chosen_idx].to_dict()

        t_intel_start = time.perf_counter()
        report = generate_threat_intel(row_dict)
        intel_ms = round((time.perf_counter() - t_intel_start) * 1000.0, 2)

        c_left, c_mid, c_right = st.columns([1.05, 0.95, 1.35])

        with c_left:
            st.markdown('<div class="hp-card hp-card-amber"><b>1 · INPUT — Raw Cowrie Honeypot JSON</b></div>', unsafe_allow_html=True)
            st.code(row_dict["raw_preview_json"], language="json")

        with c_mid:
            st.markdown(
                f"""
                <div class="hp-card hp-card-cyan">
                    <b>2 · ML TRIAGE GATE ({metrics['avg_ms_per_session']} ms)</b><br/><br/>
                    <span class="hp-badge badge-crit">{report.severity} · {report.ml_risk_score}</span>
                    <span class="hp-badge badge-green">ML OVERRIDE LOCKED</span><br/><br/>
                    <b>Attacker Behavioral DNA:</b><br/>
                    <span class="hp-badge badge-cyan">{report.behavioral_dna}</span><br/>
                    <code style="color:#67E8F9;">{report.dna_fingerprint}</code><br/><br/>
                    <span style="color:#94A3B8; font-size:13px;">
                        Tracked across rotating IPs via command-sequence TF-IDF clustering.
                    </span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.markdown(
                f"""
                <div class="hp-card hp-card-emerald">
                    <b>CLOSED-LOOP ADAPTIVE DECOY HINT</b><br/>
                    <span style="color:#CBD5E1; font-size:13px;">{report.adaptive_decoy_hint}</span>
                </div>
                """,
                unsafe_allow_html=True,
            )

        with c_right:
            mitre_badges = "".join(
                f'<span class="hp-badge badge-amber">{m.technique_id} · {m.name}</span>'
                for m in report.mitre_techniques
            )
            st.markdown(
                f"""
                <div class="hp-card hp-card-emerald">
                    <b>3 · SCHEMA-LOCKED LLM THREAT CARD ({intel_ms} ms)</b><br/>
                    <span style="color:#94A3B8; font-size:12px;">Engine: {report.engine_used}</span><br/><br/>
                    <div style="font-size:14px; color:#F8FAFC; margin-bottom:10px;">{report.attack_summary}</div>
                    <b>MITRE ATT&CK Mapping:</b><br/>{mitre_badges}<br/><br/>
                    <b>Extracted IOCs:</b><br/>
                    <span style="color:#CBD5E1; font-size:13px;">
                        IP: <code>{report.iocs.attacker_ip}</code> · Sensor: <code>{report.iocs.targeted_sensor}</code><br/>
                        Payloads: <code>{", ".join(report.iocs.payload_urls) or "None"}</code>
                    </span>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.markdown("**One-Click Defense Pack (`iptables` & `STIX 2.1`)**")
            st.code(f"{report.iptables_rule}\n# {report.fail2ban_hint}", language="bash")
            st.download_button(
                label="⬇️ Download STIX 2.1 Bundle (.json)",
                data=json.dumps(report.stix_bundle, indent=2),
                file_name=f"honeypulse_{report.session_id}_stix21.json",
                mime="application/json",
                use_container_width=True,
            )

# TAB 2: Funnel & Behavioral DNA (Screenshot #2)
with tab_funnel:
    f_col, d_col = st.columns([1.15, 1.0])

    with f_col:
        st.markdown('<div class="hp-card hp-card-cyan"><b>Cost-Controlled Noise-to-Intel Funnel</b></div>', unsafe_allow_html=True)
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
        st.plotly_chart(funnel_fig, use_container_width=True)

    with d_col:
        st.markdown('<div class="hp-card hp-card-emerald"><b>Attacker Behavioral DNA Clusters (IP-Agnostic)</b></div>', unsafe_allow_html=True)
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
        st.plotly_chart(bar_fig, use_container_width=True)

    st.markdown("**Recent Escalated Sessions (Top Threats)**")
    st.dataframe(
        escalated_df[["session_id", "src_ip", "sensor", "ml_severity", "ml_risk_score", "behavioral_dna", "dna_fingerprint"]],
        use_container_width=True,
        hide_index=True,
    )
