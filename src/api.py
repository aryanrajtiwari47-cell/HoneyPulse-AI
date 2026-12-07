"""FastAPI backend for HoneyPulse AI (CODEFORT 2027 · PS-4)."""

from __future__ import annotations

from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException

from src.config import SAMPLE_LOG_PATH
from src.etl import extract_session_features, load_cowrie_events, persist_sessions_sqlite
from src.generate_sample_data import generate_cowrie_dataset, make_live_replay_attack
from src.llm_intel import generate_threat_intel
from src.ml_gate import run_ml_triage_gate

app = FastAPI(
    title="HoneyPulse AI API",
    description="Cost-Controlled Honeypot-to-Threat-Intel Pipeline Using Hybrid ML & Schema-Locked LLM",
    version="1.0.0",
)


def _run_full_pipeline() -> Dict[str, Any]:
    if not SAMPLE_LOG_PATH.exists():
        generate_cowrie_dataset()
    events = load_cowrie_events(SAMPLE_LOG_PATH)
    df = extract_session_features(events)
    triaged_df, metrics = run_ml_triage_gate(df)
    persist_sessions_sqlite(triaged_df)
    escalated = triaged_df[triaged_df["send_to_llm"]].sort_values("ml_risk_score", ascending=False)
    reports = [generate_threat_intel(row.to_dict()).model_dump() for _, row in escalated.iterrows()]
    return {"metrics": metrics, "threats": reports}


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "service": "HoneyPulse AI", "track": "Track 2 · PS-4"}


@app.get("/metrics")
def get_metrics() -> Dict[str, Any]:
    return _run_full_pipeline()["metrics"]


@app.get("/threats")
def list_threats() -> List[Dict[str, Any]]:
    return _run_full_pipeline()["threats"]


@app.get("/threats/{session_id}")
def get_threat(session_id: str) -> Dict[str, Any]:
    threats = _run_full_pipeline()["threats"]
    for t in threats:
        if t["session_id"] == session_id:
            return t
    raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found in escalated threats.")


@app.post("/replay")
def replay_live_attack(src_ip: str = "192.168.56.99") -> Dict[str, Any]:
    """Simulate a live Mirai-ARM7 attack through the full Hybrid ML + LLM pipeline."""
    if not SAMPLE_LOG_PATH.exists():
        generate_cowrie_dataset()
    events = load_cowrie_events(SAMPLE_LOG_PATH) + make_live_replay_attack(src_ip=src_ip)
    df = extract_session_features(events)
    triaged_df, metrics = run_ml_triage_gate(df)
    latest = triaged_df.iloc[-1].to_dict()
    report = generate_threat_intel(latest).model_dump()
    return {"metrics": metrics, "live_report": report}
