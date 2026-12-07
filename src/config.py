"""Centralized configuration for HoneyPulse AI (CODEFORT 2027 · PS-4)."""

from pathlib import Path
import os

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
SAMPLE_LOG_PATH = DATA_DIR / "cowrie_sample.json"
DB_PATH = DATA_DIR / "honeypulse.db"
METRICS_PATH = DATA_DIR / "model_metrics.json"

# ML Gate thresholds
ML_CRITICAL_THRESHOLD = 0.72
ML_HIGH_THRESHOLD = 0.50

# Gemini API configuration (optional — automatic offline fallback if unset)
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

# Estimated token cost model (USD per 1M input/output tokens, illustrative comparison)
AVG_RAW_SESSION_TOKENS = 420
AVG_INTEL_OUTPUT_TOKENS = 280
