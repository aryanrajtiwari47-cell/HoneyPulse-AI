"""Unit and integration tests for HoneyPulse AI (CODEFORT 2027 · PS-4)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from src.api import app
from src.etl import extract_session_features
from src.generate_sample_data import generate_cowrie_dataset, make_live_replay_attack
from src.llm_intel import ThreatIntelReport, generate_threat_intel
from src.ml_gate import run_ml_triage_gate


def test_etl_and_ml_noise_filtering(tmp_path):
    log_path = tmp_path / "cowrie_test.json"
    events = generate_cowrie_dataset(total_sessions=100, critical_sessions=8, seed=7, output_path=log_path)
    df = extract_session_features(events)
    assert len(df) == 100

    triaged, metrics = run_ml_triage_gate(df)
    assert metrics["total_sessions"] == 100
    assert metrics["noise_filtered_pct"] >= 85.0
    assert metrics["escalated_to_llm"] >= 6
    assert metrics["token_cost_saved_pct"] >= 85.0
    assert "behavioral_dna" in triaged.columns


def test_schema_locked_threat_intel_and_stix(tmp_path):
    log_path = tmp_path / "cowrie_test.json"
    events = generate_cowrie_dataset(total_sessions=40, critical_sessions=5, seed=11, output_path=log_path)
    events += make_live_replay_attack(src_ip="192.168.56.201")
    df = extract_session_features(events)
    triaged, _ = run_ml_triage_gate(df)

    crit_row = triaged[triaged["src_ip"] == "192.168.56.201"].iloc[0].to_dict()
    report = generate_threat_intel(crit_row, use_gemini=False)
    assert isinstance(report, ThreatIntelReport)
    assert report.severity == "CRITICAL"
    assert report.ml_override_locked is True
    assert "iptables -A INPUT -s 192.168.56.201 -j DROP" == report.iptables_rule
    assert report.stix_bundle["spec_version"] == "2.1"
    mitre_ids = {m.technique_id for m in report.mitre_techniques}
    assert "T1110" in mitre_ids
    assert "T1105" in mitre_ids


def test_fastapi_endpoints():
    client = TestClient(app)
    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_metrics = client.get("/metrics")
    assert r_metrics.status_code == 200
    assert r_metrics.json()["noise_filtered_pct"] >= 85.0

    r_threats = client.get("/threats")
    assert r_threats.status_code == 200
    assert len(r_threats.json()) >= 5

    r_replay = client.post("/replay?src_ip=192.168.56.222")
    assert r_replay.status_code == 200
    assert r_replay.json()["live_report"]["src_ip"] == "192.168.56.222"
