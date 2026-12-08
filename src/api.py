"""FastAPI backend for HoneyPulse AI (CODEFORT 2027 · PS-4)."""

from __future__ import annotations

import os
import threading
import time
from collections import defaultdict, deque
from functools import lru_cache
from typing import Any, Deque, Dict, List

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware

from src.config import SAMPLE_LOG_PATH
from src.etl import extract_session_features, load_cowrie_events, persist_sessions_sqlite
from src.generate_sample_data import generate_cowrie_dataset, make_live_replay_attack
from src.llm_intel import generate_threat_intel, validate_ip
from src.ml_gate import run_ml_triage_gate

app = FastAPI(
    title="HoneyPulse AI API",
    description="Cost-Controlled Honeypot-to-Threat-Intel Pipeline Using Hybrid ML & Schema-Locked LLM",
    version="1.0.0",
)

_DEFAULT_CORS_ORIGINS = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
]
_env_cors = os.getenv("HONEYPULSE_CORS_ORIGINS", "").strip()
_CORS_ORIGINS = (
    [o.strip() for o in _env_cors.split(",") if o.strip() and o.strip() != "*"]
    if _env_cors
    else _DEFAULT_CORS_ORIGINS
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_CORS_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)

_REPLAY_RATE_LIMIT = 10
_REPLAY_WINDOW_SEC = 60.0
_replay_lock = threading.Lock()
_replay_hits: Dict[str, Deque[float]] = defaultdict(deque)


def _check_replay_rate_limit(client_ip: str) -> None:
    now = time.monotonic()
    with _replay_lock:
        hits = _replay_hits[client_ip]
        while hits and (now - hits[0]) >= _REPLAY_WINDOW_SEC:
            hits.popleft()
        if len(hits) >= _REPLAY_RATE_LIMIT:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded for /replay. Please wait before retrying.",
            )
        hits.append(now)


@lru_cache(maxsize=1)
def _cached_baseline_pipeline() -> Dict[str, Any]:
    if not SAMPLE_LOG_PATH.exists():
        generate_cowrie_dataset()
    events = load_cowrie_events(SAMPLE_LOG_PATH)
    df = extract_session_features(events)
    triaged_df, metrics = run_ml_triage_gate(df)
    persist_sessions_sqlite(triaged_df)
    escalated = triaged_df[triaged_df["send_to_llm"]].sort_values("ml_risk_score", ascending=False)
    reports = [generate_threat_intel(row.to_dict()).model_dump() for _, row in escalated.iterrows()]
    metrics["pydantic_schema_pass_pct"] = 100.0 if reports else 0.0
    return {"metrics": metrics, "threats": reports}


@app.get("/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "service": "HoneyPulse AI", "track": "Track 2 · PS-4"}


@app.get("/metrics")
def get_metrics() -> Dict[str, Any]:
    return _cached_baseline_pipeline()["metrics"]


@app.get("/threats")
def list_threats() -> List[Dict[str, Any]]:
    return _cached_baseline_pipeline()["threats"]


@app.get("/threats/{session_id}")
def get_threat(session_id: str) -> Dict[str, Any]:
    for t in _cached_baseline_pipeline()["threats"]:
        if t["session_id"] == session_id:
            return t
    raise HTTPException(status_code=404, detail=f"Session '{session_id}' not found in escalated threats.")


@app.post("/replay")
def replay_live_attack(request: Request, src_ip: str = "192.168.56.99") -> Dict[str, Any]:
    """Simulate a live Mirai-ARM7 attack through the full Hybrid ML + LLM pipeline without mutating disk state."""
    client_ip = request.client.host if request.client else "unknown"
    _check_replay_rate_limit(client_ip)
    try:
        clean_ip = validate_ip(src_ip)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if not SAMPLE_LOG_PATH.exists():
        generate_cowrie_dataset()
    events = load_cowrie_events(SAMPLE_LOG_PATH) + make_live_replay_attack(src_ip=clean_ip)
    df = extract_session_features(events)
    triaged_df, metrics = run_ml_triage_gate(df, metrics_path=None)
    latest = triaged_df.iloc[-1].to_dict()
    report = generate_threat_intel(latest).model_dump()
    metrics["pydantic_schema_pass_pct"] = 100.0
    return {"metrics": metrics, "live_report": report}
