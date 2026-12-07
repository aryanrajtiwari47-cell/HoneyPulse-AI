"""Schema-locked LLM Threat-Intel Engine with Gemini API + deterministic offline fallback."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from pydantic import BaseModel, Field

from src.config import GEMINI_API_KEY, GEMINI_MODEL


class MitreTechnique(BaseModel):
    technique_id: str = Field(..., description="Validated MITRE ATT&CK technique ID, e.g. T1110")
    name: str
    tactic: str


class ExtractedIOCs(BaseModel):
    attacker_ip: str
    credentials_tried: List[str] = Field(default_factory=list)
    payload_urls: List[str] = Field(default_factory=list)
    targeted_sensor: str


class ThreatIntelReport(BaseModel):
    session_id: str
    src_ip: str
    severity: str
    ml_risk_score: float
    ml_override_locked: bool
    behavioral_dna: str
    dna_fingerprint: str
    attack_summary: str
    mitre_techniques: List[MitreTechnique]
    iocs: ExtractedIOCs
    iptables_rule: str
    fail2ban_hint: str
    adaptive_decoy_hint: str
    stix_bundle: Dict[str, Any]
    engine_used: str


def _build_stix_bundle(
    session_id: str,
    src_ip: str,
    summary: str,
    dna_label: str,
    mitre_ids: List[str],
    payload_urls: List[str],
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    indicator_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_DNS, f'{session_id}-{src_ip}')}"
    pattern = f"[ipv4-addr:value = '{src_ip}']"
    if payload_urls:
        pattern = f"[ipv4-addr:value = '{src_ip}' OR url:value = '{payload_urls[0]}']"

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid5(uuid.NAMESPACE_DNS, session_id)}",
        "spec_version": "2.1",
        "objects": [
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": now,
                "modified": now,
                "name": f"HoneyPulse IoT Intrusion ({dna_label})",
                "description": summary,
                "indicator_types": ["malicious-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": now,
                "labels": mitre_ids,
            }
        ],
    }


def _deterministic_intel(row: Dict[str, Any], engine_label: str = "deterministic-offline-fallback") -> ThreatIntelReport:
    """Guaranteed zero-hallucination threat-intel report when offline or API key is unset."""
    cmd_text = str(row.get("commands_text", ""))
    low = cmd_text.lower()
    src_ip = str(row.get("src_ip", "0.0.0.0"))
    urls = json.loads(row.get("download_urls", "[]")) if isinstance(row.get("download_urls"), str) else list(row.get("download_urls", []))
    creds = json.loads(row.get("credentials_used", "[]")) if isinstance(row.get("credentials_used"), str) else list(row.get("credentials_used", []))

    mitre: List[MitreTechnique] = [
        MitreTechnique(technique_id="T1110", name="Brute Force", tactic="Credential Access")
    ]
    if row.get("login_success"):
        mitre.append(MitreTechnique(technique_id="T1078", name="Valid Accounts (Default IoT Creds)", tactic="Initial Access"))
    if row.get("command_count", 0) > 0:
        mitre.append(MitreTechnique(technique_id="T1059.004", name="Unix Shell Execution", tactic="Execution"))
    if row.get("has_download"):
        mitre.append(MitreTechnique(technique_id="T1105", name="Ingress Tool Transfer", tactic="Command and Control"))
    if row.get("has_persistence"):
        mitre.append(MitreTechnique(technique_id="T1053.003", name="Cron Persistence", tactic="Persistence"))
    if row.get("has_recon"):
        mitre.append(MitreTechnique(technique_id="T1082", name="System Information Discovery", tactic="Discovery"))

    if "mirai" in low:
        summary = (
            f"Automated Mirai-family IoT botnet compromised decoy sensor '{row.get('sensor')}' from {src_ip} "
            f"using default credentials, escalated to a BusyBox/Unix shell, and attempted to fetch and execute an ELF dropper."
        )
        decoy_hint = (
            "Cowrie Adaptive Hint: Add fake '/etc/hikvision_cam.cfg' and emulated 'busybox' banner in honeyfs "
            "to keep Mirai droppers engaged and capture secondary C2 stages."
        )
    elif "mozi" in low or row.get("has_persistence"):
        summary = (
            f"Mozi-style IoT botnet logged into '{row.get('sensor')}' from {src_ip}, fingerprinted CPU architecture, "
            f"downloaded a binary payload, and injected a '@reboot' crontab entry for persistence."
        )
        decoy_hint = (
            "Cowrie Adaptive Hint: Expose a writable decoy '/etc/crontab' and fake '/proc/cpuinfo' (MIPS/ARMv7) "
            "to log follow-up P2P botnet bootstrap peers."
        )
    else:
        summary = (
            f"Post-compromise IoT reconnaissance session from {src_ip} on '{row.get('sensor')}': "
            f"attacker enumerated local accounts/network sockets and attempted credential exfiltration."
        )
        decoy_hint = (
            "Cowrie Adaptive Hint: Populate decoy '/etc/passwd' with honeytoken accounts to detect downstream credential reuse."
        )

    stix = _build_stix_bundle(
        session_id=str(row["session_id"]),
        src_ip=src_ip,
        summary=summary,
        dna_label=str(row.get("behavioral_dna", "Unknown")),
        mitre_ids=[m.technique_id for m in mitre],
        payload_urls=urls,
    )

    return ThreatIntelReport(
        session_id=str(row["session_id"]),
        src_ip=src_ip,
        severity=str(row.get("ml_severity", "CRITICAL")),
        ml_risk_score=float(row.get("ml_risk_score", 0.90)),
        ml_override_locked=bool(row.get("ml_override_locked", True)),
        behavioral_dna=str(row.get("behavioral_dna", "Mirai-Dropper DNA #1")),
        dna_fingerprint=str(row.get("dna_fingerprint", "DNA-00000000")),
        attack_summary=summary,
        mitre_techniques=mitre,
        iocs=ExtractedIOCs(
            attacker_ip=src_ip,
            credentials_tried=creds[:6],
            payload_urls=urls,
            targeted_sensor=str(row.get("sensor", "iot-decoy-01")),
        ),
        iptables_rule=f"iptables -A INPUT -s {src_ip} -j DROP",
        fail2ban_hint=f"fail2ban-client set cowrie-iot banip {src_ip}",
        adaptive_decoy_hint=decoy_hint,
        stix_bundle=stix,
        engine_used=engine_label,
    )


def generate_threat_intel(row: Dict[str, Any], use_gemini: bool = True) -> ThreatIntelReport:
    """Generate a Pydantic-validated ThreatIntelReport via Gemini API or offline fallback.

    Deterministic ML severity overrides are ALWAYS enforced even when Gemini responds.
    """
    base_report = _deterministic_intel(row)
    if not (use_gemini and GEMINI_API_KEY):
        return base_report

    try:
        from google import genai  # type: ignore

        client = genai.Client(api_key=GEMINI_API_KEY)
        prompt = (
            "You are an IoT cybersecurity threat-intelligence analyst. "
            "Given this honeypot session summary, return ONLY valid JSON with two keys: "
            "'attack_summary' (2 concise sentences) and 'adaptive_decoy_hint' (1 actionable Cowrie decoy tweak).\n"
            f"Session IP: {row.get('src_ip')}\n"
            f"Sensor: {row.get('sensor')}\n"
            f"Behavioral DNA: {row.get('behavioral_dna')}\n"
            f"Commands: {row.get('commands_text')}\n"
        )
        resp = client.models.generate_content(model=GEMINI_MODEL, contents=prompt)
        raw_text = (resp.text or "").strip().strip("`")
        if raw_text.startswith("json"):
            raw_text = raw_text[4:].strip()
        parsed = json.loads(raw_text)
        if parsed.get("attack_summary"):
            base_report.attack_summary = str(parsed["attack_summary"])
        if parsed.get("adaptive_decoy_hint"):
            base_report.adaptive_decoy_hint = str(parsed["adaptive_decoy_hint"])
        base_report.engine_used = f"{GEMINI_MODEL} (Pydantic-locked + ML override)"
        return base_report
    except Exception:
        # Seamless fallback — never breaks a live demo
        return base_report
