# HoneyPulse AI 🛡️
**CODEFORT 2027 · Track 2: AI/ML for Security · PS-4: Honeypot-to-Threat-Intel Pipeline Using Hybrid ML/LLM Architecture**

HoneyPulse AI is a **cost-controlled, closed-loop IoT threat-intelligence pipeline** that ingests isolated **Cowrie SSH/Telnet honeypot JSON logs**, filters out **90%+ repetitive brute-force noise** via fast `scikit-learn` ML triage + **Attacker Behavioral DNA** clustering, and escalates only critical post-compromise sessions to a **Pydantic schema-locked LLM** (with automatic deterministic offline fallback) to output **MITRE ATT&CK tags, STIX 2.1 JSON, `iptables` block rules, and Adaptive Decoy Hints**.

## Architecture

```
Isolated Cowrie Logs ─▶ Session ETL ─▶ Fast ML Gate (scikit-learn) ─▶ Schema-Locked LLM (Gemini + Fallback) ─▶ One-Click Defense Pack
         ▲                               (90%+ Noise Dropped +               (MITRE ATT&CK + IOCs +               (STIX 2.1 + iptables +
         │                                Attacker Behavioral DNA)            Deterministic ML Override)           Streamlit Dashboard)
         └────────────────────────── Closed-Loop Adaptive Decoy Hints ─────────────────────────────────────────────────────┘
```

## Key Innovations
- **Cost-Controlled ML Funnel:** Isolation Forest + deterministic risk scoring drops ~91% of brute-force scan noise in milliseconds before any LLM token is spent.
- **Attacker Behavioral DNA:** TF-IDF + K-Means command-sequence clustering tracks returning IoT botnets (Mirai, Mozi, Recon) even when attackers rotate IPs.
- **Anti-Hallucination Guardrails:** Strict Pydantic schema validation + deterministic ML severity overrides + zero-downtime offline rule fallback.
- **One-Click Defense Pack & Closed Loop:** Exports ready-to-run `iptables` block rules, standard **STIX 2.1** bundles, and Cowrie **Adaptive Decoy Hints**.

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
- `GET /health` — Service status
- `GET /metrics` — Noise-filtering %, ML triage latency, and estimated LLM token savings
- `GET /threats` — All escalated critical sessions with validated MITRE ATT&CK, IOCs, STIX 2.1, and `iptables` rules
- `POST /replay` — Simulates a live Mirai-ARM7 attack through the full Hybrid ML + LLM pipeline

## Safety Boundary
All datasets and attack replays run **100% locally in isolation** using synthetic/replayed Cowrie JSON logs with zero public-internet exposure.
