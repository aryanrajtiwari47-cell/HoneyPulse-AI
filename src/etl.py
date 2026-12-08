"""ETL module: parses Cowrie SSH/Telnet JSON logs into session-level features and SQLite."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List

import pandas as pd

from src.config import DB_PATH, SAMPLE_LOG_PATH

SESSION_COLUMNS = [
    "session_id",
    "timestamp",
    "src_ip",
    "protocol",
    "sensor",
    "failed_logins",
    "login_success",
    "command_count",
    "has_download",
    "has_chmod_exec",
    "has_persistence",
    "has_recon",
    "has_shell_escalation",
    "duration_sec",
    "commands_text",
    "download_urls",
    "credentials_used",
    "raw_preview_json",
]

_CHMOD_EXEC_RE = re.compile(r"(?:^|[;\s|&])(?:chmod\s+|\./[^\s]+)")
_SHELL_ESC_RE = re.compile(r"(?:^|[;\s|&])(?:enable|system|shell|busybox)(?:$|[;\s|&])")
_DOWNLOAD_RE = re.compile(r"(?:^|[;\s|&])(?:wget|curl)\s+")
_PERSIST_RE = re.compile(r"(?:crontab|@reboot|/etc/rc\.)")
_RECON_RE = re.compile(r"(?:/etc/passwd|/etc/shadow|\buname\b|\bnetstat\b|/proc/cpuinfo)")
_SAFE_SESSION_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def sanitize_session_id(raw_sid: Any) -> str:
    """Restrict session_id to safe filename/identifier characters, hashing invalid values."""
    sid = str(raw_sid or "").strip()
    if _SAFE_SESSION_RE.match(sid) and ".." not in sid:
        return sid
    return "sess-" + hashlib.sha256(sid.encode("utf-8", errors="replace")).hexdigest()[:12]


def _safe_float(val: Any, default: float = 0.0) -> float:
    try:
        return float(val) if val is not None else default
    except (TypeError, ValueError):
        return default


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
    if not isinstance(events, list) or not events:
        return pd.DataFrame(columns=SESSION_COLUMNS)

    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        if not isinstance(ev, dict):
            continue
        sid = sanitize_session_id(ev.get("session", "unknown"))
        grouped[sid].append(ev)

    if not grouped:
        return pd.DataFrame(columns=SESSION_COLUMNS)

    rows: List[Dict[str, Any]] = []
    for sid, evs in grouped.items():
        src_ip = next((str(e.get("src_ip")) for e in evs if e.get("src_ip")), "0.0.0.0")
        protocol = next((str(e.get("protocol")) for e in evs if e.get("protocol")), "ssh")
        sensor = next((str(e.get("sensor")) for e in evs if e.get("sensor")), "iot-decoy-01")
        timestamp = next((str(e.get("timestamp")) for e in evs if e.get("timestamp")), "")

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
            (_safe_float(e.get("duration", 0.0)) for e in evs if e.get("eventid") == "cowrie.session.closed"),
            0.0,
        )

        has_download = int(bool(download_urls) or bool(_DOWNLOAD_RE.search(cmd_blob)))
        has_chmod_exec = int(bool(_CHMOD_EXEC_RE.search(cmd_blob)))
        has_persistence = int(bool(_PERSIST_RE.search(cmd_blob)))
        has_recon = int(bool(_RECON_RE.search(cmd_blob)))
        has_shell_escalation = int(bool(_SHELL_ESC_RE.search(cmd_blob)))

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

    return pd.DataFrame(rows, columns=SESSION_COLUMNS)


def persist_sessions_sqlite(df: pd.DataFrame, db_path: Path = DB_PATH) -> None:
    """Persist triaged session features into SQLite for API & audit trail."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path, timeout=30.0) as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        df.to_sql("sessions", conn, if_exists="replace", index=False)
