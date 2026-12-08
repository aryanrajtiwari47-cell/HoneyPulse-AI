"""Fast ML Triage Gate & Attacker Behavioral DNA clustering using scikit-learn."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.cluster import KMeans
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler

from src.config import (
    AVG_INTEL_OUTPUT_TOKENS,
    AVG_RAW_SESSION_TOKENS,
    METRICS_PATH,
    ML_CRITICAL_THRESHOLD,
    ML_HIGH_THRESHOLD,
)

FEATURE_COLS = [
    "failed_logins",
    "login_success",
    "command_count",
    "has_download",
    "has_chmod_exec",
    "has_persistence",
    "has_recon",
    "has_shell_escalation",
    "duration_sec",
]

TRIAGED_EXTRA_COLS = [
    "ml_risk_score",
    "ml_severity",
    "send_to_llm",
    "ml_override_locked",
    "behavioral_dna",
    "dna_fingerprint",
]


def _behavioral_dna_name(commands_text: str, cluster_id: int) -> str:
    """Assign a human-readable Behavioral DNA cluster tag from command patterns."""
    low = commands_text.lower()
    if "mirai" in low or ("wget" in low and "chmod" in low and "rm -rf" in low):
        return f"Mirai-Dropper DNA #{cluster_id + 1}"
    if "mozi" in low or "crontab" in low or "@reboot" in low:
        return f"Mozi-Persistence DNA #{cluster_id + 1}"
    if "/etc/passwd" in low or "/etc/shadow" in low or "netstat" in low:
        return f"IoT-Recon-Exfil DNA #{cluster_id + 1}"
    if low.strip():
        return f"Shell-Probe DNA #{cluster_id + 1}"
    return "Automated-BruteForce-Noise"


def _dna_hash(commands_text: str) -> str:
    if not commands_text.strip():
        return "NOISE-0000"
    normalized = " ".join(
        tok
        for tok in commands_text.lower().split()
        if not tok.startswith("http://") and not tok.startswith("https://")
    )
    return "DNA-" + hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:8].upper()


def _empty_metrics() -> Dict[str, Any]:
    return {
        "total_sessions": 0,
        "noise_dropped": 0,
        "escalated_to_llm": 0,
        "noise_filtered_pct": 0.0,
        "ml_latency_ms": 0.0,
        "avg_ms_per_session": 0.0,
        "pure_llm_tokens_est": 0,
        "hybrid_tokens_est": 0,
        "token_cost_saved_pct": 0.0,
        "unique_dna_clusters": 0,
        "pydantic_schema_pass_pct": 0.0,
    }


def run_ml_triage_gate(
    df: pd.DataFrame,
    metrics_path: Optional[Path] = METRICS_PATH,
    high_threshold: float = ML_HIGH_THRESHOLD,
    critical_threshold: float = ML_CRITICAL_THRESHOLD,
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Run IsolationForest + deterministic risk scoring + Behavioral DNA clustering.

    Args:
        df: Session feature DataFrame from extract_session_features().
        metrics_path: Optional path to write metrics JSON (pass None for tests/replays).
        high_threshold: Interactive ML gate cutoff (sessions >= high_threshold escalate to LLM).
        critical_threshold: Cutoff for CRITICAL severity label.
    """
    t0 = time.perf_counter()
    out = df.copy()

    if out.empty:
        for col in TRIAGED_EXTRA_COLS:
            out[col] = pd.Series(dtype=object)
        return out, _empty_metrics()

    effective_critical = max(critical_threshold, high_threshold + 0.12)

    X = out[FEATURE_COLS].fillna(0.0).to_numpy(dtype=float)
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    contamination = min(0.15, max(0.05, float((out["login_success"] > 0).mean()) or 0.08))
    iso = IsolationForest(n_estimators=120, contamination=contamination, random_state=42)
    iso.fit(X_scaled)
    raw_scores = -iso.decision_function(X_scaled)
    min_s, max_s = float(raw_scores.min()), float(raw_scores.max())
    norm_anomaly = (raw_scores - min_s) / (max_s - min_s + 1e-9)

    composite_scores = []
    severities = []
    llm_escalated = []
    ml_overrides = []

    for pos, (_, row) in enumerate(out.iterrows()):
        score = float(norm_anomaly[pos]) * 0.35
        score += 0.25 * float(row["login_success"])
        score += 0.18 * float(row["has_download"])
        score += 0.12 * float(row["has_chmod_exec"] or row["has_persistence"])
        score += 0.06 * float(row["has_recon"])
        score += 0.04 * float(row["has_shell_escalation"])
        score = round(min(0.99, max(0.02, score)), 2)

        override = bool(row["login_success"] == 1 and (row["has_download"] == 1 or row["command_count"] >= 2))
        if override and score < 0.85:
            score = round(max(score, 0.88), 2)

        if score >= effective_critical:
            sev = "CRITICAL"
            escalate = True
        elif score >= high_threshold:
            sev = "HIGH"
            escalate = True
        else:
            sev = "NOISE_DROPPED"
            escalate = False

        composite_scores.append(score)
        severities.append(sev)
        llm_escalated.append(escalate)
        ml_overrides.append(override)

    out["ml_risk_score"] = composite_scores
    out["ml_severity"] = severities
    out["send_to_llm"] = llm_escalated
    out["ml_override_locked"] = ml_overrides

    dna_labels = ["Automated-BruteForce-Noise"] * len(out)
    dna_hashes = [_dna_hash(str(txt)) for txt in out["commands_text"]]

    esc_indices = np.where(out["send_to_llm"].to_numpy())[0]
    if len(esc_indices) >= 2:
        esc_texts = [str(out.iloc[idx]["commands_text"]) or "empty" for idx in esc_indices]
        vec = TfidfVectorizer(ngram_range=(1, 2), max_features=128)
        X_txt = vec.fit_transform(esc_texts)
        n_clusters = min(3, len(esc_indices))
        km = KMeans(n_clusters=n_clusters, random_state=42, n_init=10)
        cluster_ids = km.fit_predict(X_txt)
        for pos, cid in zip(esc_indices, cluster_ids):
            dna_labels[pos] = _behavioral_dna_name(str(out.iloc[pos]["commands_text"]), int(cid))
    elif len(esc_indices) == 1:
        pos = esc_indices[0]
        dna_labels[pos] = _behavioral_dna_name(str(out.iloc[pos]["commands_text"]), 0)

    out["behavioral_dna"] = dna_labels
    out["dna_fingerprint"] = dna_hashes

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    total = int(len(out))
    escalated_count = int(out["send_to_llm"].sum())
    dropped_count = total - escalated_count
    noise_filtered_pct = round((dropped_count / total) * 100.0, 1) if total else 0.0

    pure_llm_tokens = total * (AVG_RAW_SESSION_TOKENS + AVG_INTEL_OUTPUT_TOKENS)
    hybrid_tokens = escalated_count * (AVG_RAW_SESSION_TOKENS + AVG_INTEL_OUTPUT_TOKENS)
    token_savings_pct = (
        round(((pure_llm_tokens - hybrid_tokens) / pure_llm_tokens) * 100.0, 1) if pure_llm_tokens else 0.0
    )

    metrics = {
        "total_sessions": total,
        "noise_dropped": dropped_count,
        "escalated_to_llm": escalated_count,
        "noise_filtered_pct": noise_filtered_pct,
        "ml_latency_ms": elapsed_ms,
        "avg_ms_per_session": round(elapsed_ms / max(total, 1), 3),
        "pure_llm_tokens_est": pure_llm_tokens,
        "hybrid_tokens_est": hybrid_tokens,
        "token_cost_saved_pct": token_savings_pct,
        "unique_dna_clusters": int(out.loc[out["send_to_llm"], "behavioral_dna"].nunique()),
        "pydantic_schema_pass_pct": None,
        "active_threshold": round(float(high_threshold), 2),
    }

    if metrics_path is not None:
        metrics_path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(metrics, indent=2)
        tmp_path: Optional[Path] = None
        try:
            with tempfile.NamedTemporaryFile(
                "w", dir=metrics_path.parent, delete=False, encoding="utf-8", suffix=".tmp"
            ) as tmp:
                tmp.write(payload)
                tmp.flush()
                os.fsync(tmp.fileno())
                tmp_path = Path(tmp.name)
            os.replace(tmp_path, metrics_path)
        finally:
            if tmp_path is not None and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    return out, metrics
