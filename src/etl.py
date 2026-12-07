"""ETL module: parses Cowrie SSH/Telnet JSON logs into session-level features and SQLite."""

from __future__ import annotations

import json
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd

from src.config import DB_PATH, SAMPLE_LOG_PATH


def load_cowrie_events(log_path: Path = SAMPLE_LOG_PATH) -> List[Dict[str, Any]]:
    """Load Cowrie events from either a JSON array file or newline-delimited JSON."""
    text = log_path.read_text(encoding="utf-8").strip()
    if not text:
        return []
    if text.startswith("["):
        return json.loads(text)
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def extract_session_features(events: List[Dict[str, Any]]) -> pd.DataFrame:
    """Aggregate raw Cowrie events into one feature row per honeypot session."""
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        sid = ev.get("session", "unknown")
        grouped[sid].append(ev)

    rows: List[Dict[str, Any]] = []
    for sid, evs in grouped.items():
        src_ip = next((e.get("src_ip", "0.0.0.0") for e in evs if e.get("src_ip")), "0.0.0.0")
        protocol = next((e.get("protocol", "ssh") for e in evs if e.get("protocol")), "ssh")
        sensor = next((e.get("sensor", "iot-decoy-01") for e in evs if e.get("sensor")), "iot-decoy-01")
        timestamp = next((e.get("timestamp", "") for e in evs if e.get("timestamp")), "")

        failed_logins = sum(1 for e in evs if e.get("eventid") == "cowrie.login.failed")
        login_success = int(any(e.get("eventid") == "cowrie.login.success" for e in evs))

        commands = [str(e.get("input", "")) for e in evs if e.get("eventid") == "cowrie.command.input"]
        cmd_blob = " ; ".join(commands).lower()

        download_urls = [
            str(e.get("url", ""))
            for e in evs
            if e.get("eventid") == "cowrie.session.file_download" and e.get("url")
        ]
        creds = [
            f"{e.get('username', '')}:{e.get('password', '')}"
            for e in evs
            if e.get("eventid") in ("cowrie.login.failed", "cowrie.login.success")
        ]
        duration = next(
            (float(e.get("duration", 0.0)) for e in evs if e.get("eventid") == "cowrie.session.closed"),
            0.0,
        )

        has_download = int(bool(download_urls) or "wget " in cmd_blob or "curl " in cmd_blob)
        has_chmod_exec = int("chmod " in cmd_blob or "./." in cmd_blob or "./" in cmd_blob)
        has_persistence = int("crontab" in cmd_blob or "@reboot" in cmd_blob or "/etc/rc" in cmd_blob)
        has_recon = int(
            any(k in cmd_blob for k in ("/etc/passwd", "/etc/shadow", "uname", "netstat", "cpuinfo"))
        )
        has_shell_escalation = int(any(k in cmd_blob for k in ("enable", "system", "shell", "busybox")))

        # Compact raw snippet for UI / Slide proof
        raw_preview = [
            {k: v for k, v in e.items() if k in ("eventid", "src_ip", "username", "password", "input", "url")}
            for e in evs
            if e.get("eventid")
            in (
                "cowrie.login.success",
                "cowrie.command.input",
                "cowrie.session.file_download",
                "cowrie.login.failed",
            )
        ][:6]

        rows.append(
            {
                "session_id": sid,
                "timestamp": timestamp,
                "src_ip": src_ip,
                "protocol": protocol,
                "sensor": sensor,
                "failed_logins": failed_logins,
                "login_success": login_success,
                "command_count": len(commands),
                "has_download": has_download,
                "has_chmod_exec": has_chmod_exec,
                "has_persistence": has_persistence,
                "has_recon": has_recon,
                "has_shell_escalation": has_shell_escalation,
                "duration_sec": round(duration, 2),
                "commands_text": " ; ".join(commands),
                "download_urls": json.dumps(download_urls),
                "credentials_used": json.dumps(sorted(set(creds))),
                "raw_preview_json": json.dumps(raw_preview, indent=2),
            }
        )

    return pd.DataFrame(rows)


def persist_sessions_sqlite(df: pd.DataFrame, db_path: Path = DB_PATH) -> None:
    """Persist triaged session features into SQLite for API & audit trail."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        df.to_sql("sessions", conn, if_exists="replace", index=False)
