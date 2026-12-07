# HoneyPulse AI 🛡️
**CODEFORT 2027 · Track 2: AI/ML for Security · PS-4: Honeypot-to-Threat-Intel Pipeline Using Hybrid ML/LLM Architecture**

HoneyPulse AI is a **cost-controlled IoT honeypot-to-threat-intelligence pipeline** that ingests isolated **Cowrie SSH/Telnet JSON logs**, filters out **91.7% repetitive brute-force noise** (measured on our 120-session synthetic Cowrie benchmark dataset) via fast `scikit-learn` ML triage + **Attacker Behavioral DNA** clustering, and escalates only critical post-compromise sessions to a **Pydantic schema-locked LLM** (with automatic deterministic offline fallback) to output **MITRE ATT&CK tags, STIX 2.1 JSON, `iptables` block rules, and advisory Adaptive Decoy Hints**.

## Architecture

```
Isolated Cowrie Logs ─▶ Session ETL ─▶ Fast ML Gate (scikit-learn) ─▶ Schema-Locked LLM (Gemini + Fallback) ─▶ One-Click Defense Pack
         ▲                               (91.7% Noise Dropped +              (MITRE ATT&CK + IOCs +               (STIX 2.1 + iptables +
         │                                Attacker Behavioral DNA)            Deterministic ML Override)           Streamlit Dashboard)
         └────────────────────────── Advisory Adaptive Decoy Hints (Cowrie Config) ────────────────────────────────────────┘
```

## Key Innovations
- **Cost-Controlled ML Funnel:** Isolation Forest + deterministic risk scoring drops 110/120 (~91.7%) brute-force scan sessions in milliseconds on our synthetic benchmark before any LLM token is spent.
- **Attacker Behavioral DNA:** TF-IDF + K-Means command-sequence clustering tracks returning IoT botnets (Mirai, Mozi, Recon) even when attackers rotate IPs.
- **Anti-Hallucination & Security Guardrails:** Strict Pydantic schema validation, deterministic ML severity overrides, `ipaddress`-validated firewall/STIX output, prompt-injection delimiters, HTML-escaped UI rendering, and zero-downtime offline fallback.
- **One-Click Defense Pack & Advisory Decoy Hints:** Exports ready-to-run `iptables` block rules, standard **STIX 2.1** bundles, and advisory Cowrie configuration tweaks.

## Quickstart (Local Run)

```bash
cd HoneyPulse-AI
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 1. Generate isolated Cowrie sample dataset (120 IoT sessions)
python -m src.generate_sample_data

# 2. Run test suite
pytest -v

# 3. Launch the interactive dark-theme dashboard
streamlit run app.py

# 4. (Optional) Launch the FastAPI backend
uvicorn src.api:app --reload
```

*(Optional: set `export GEMINI_API_KEY="your-key"` to enable live Gemini 2.5 Flash enrichment. Without a key, HoneyPulse AI runs cleanly using its deterministic offline fallback.)*

## API Endpoints (`src/api.py`)
- `GET /health` — Service health status
- `GET /metrics` — Noise-filtering %, ML triage latency, and estimated LLM token savings
- `GET /threats` — All escalated critical sessions with validated MITRE ATT&CK, IOCs, STIX 2.1, and `iptables` rules
- `GET /threats/{session_id}` — Fetch a single escalated threat report by session ID (`404` if not found)
- `POST /replay?src_ip=192.168.56.99` — Simulates a live Mirai-ARM7 attack through the full Hybrid ML + LLM pipeline (`422` on invalid IP)

## Safety Boundary
All datasets and attack replays run **100% locally in isolation** using synthetic/replayed Cowrie JSON logs with zero public-internet exposure.

## Project Structure

```text
HoneyPulse-AI/
├── app.py                     # Streamlit SOC dashboard + live Mirai replay
├── requirements.txt           # Python dependencies
├── pytest.ini                 # Pytest configuration
├── data/
│   ├── cowrie_sample.json     # Synthetic 120-session Cowrie log dataset
│   ├── honeypulse.db          # SQLite session store
│   └── model_metrics.json     # ML triage & token-savings metrics
├── src/
│   ├── config.py              # Paths, thresholds, and Gemini settings
│   ├── etl.py                 # Cowrie JSON/NDJSON loader, feature extraction, SQLite
│   ├── ml_gate.py             # IsolationForest triage gate & Behavioral DNA clustering
│   ├── llm_intel.py           # Schema-locked Gemini intel + deterministic STIX/defense fallback
│   ├── api.py                 # FastAPI service
│   └── generate_sample_data.py# Synthetic Cowrie dataset & live replay generator
└── tests/
    └── test_pipeline.py       # Unit & integration test suite
```
