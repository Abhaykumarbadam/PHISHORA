"""Central configuration for Phishora AI.

All tunable values live here so that the thesis, the code and the experiments
refer to one single source of truth.  Values marked (tuned) are written to
``models/risk_config.json`` by ``scripts/train.py`` and override the defaults
below at run time.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
RAW_DIR = DATA_DIR / "raw"
PROCESSED_DIR = DATA_DIR / "processed"
MODEL_DIR = ROOT / "models"
RESULTS_DIR = ROOT / "results"
FIG_DIR = RESULTS_DIR / "figures"
DB_PATH = Path(os.environ.get("PHISHORA_DB", str(ROOT / "phishora_history.sqlite3")))
PSL_PATH = Path(__file__).resolve().parent / "public_suffix_list.dat"

RANDOM_STATE = 42

# --------------------------------------------------------------------------
# Data split (domain-disjoint): 70 % train, 10 % validation, 20 % test
# --------------------------------------------------------------------------
TEST_FRACTION = 0.20
VAL_FRACTION = 0.10

# --------------------------------------------------------------------------
# Stage-1 -> Stage-2 escalation and verdict thresholds (risk score 0..100)
# --------------------------------------------------------------------------
ESCALATION_THRESHOLD = 0.03      # tau: escalate to Stage 2 when P(phish|URL) >= tau (tuned)
SAFE_UPPER = 35.0                # score <  SAFE_UPPER            -> Safe
PHISHING_LOWER = 65.0            # score >= PHISHING_LOWER        -> Phishing
#                                  otherwise                      -> Suspicious
URL_WEIGHT = 0.25                # alpha: weight of the URL model in the fusion (tuned)
PAGE_MODEL_TYPE = "logreg"       # "xgb" | "logreg" (overridden by risk_config.json or PHISHORA_PAGE_MODEL)

# --------------------------------------------------------------------------
# Controlled investigation (Stage 2) safety limits
# --------------------------------------------------------------------------
FETCH_TIMEOUT = 8.0              # seconds per request
MAX_REDIRECTS = 8
MAX_CONTENT_BYTES = 2_000_000    # never download more than ~2 MB of HTML
USER_AGENT = ("Mozilla/5.0 (X11; Linux x86_64) PhishoraAI/1.0 "
              "(+passive security scanner; no credentials submitted)")
# Refuse to fetch private / loopback / link-local addresses (SSRF protection).
# The local demo lab sets PHISHORA_ALLOW_PRIVATE=1 explicitly.
ALLOW_PRIVATE_HOSTS = os.environ.get("PHISHORA_ALLOW_PRIVATE", "0") == "1"
# Test-lab host mapping, e.g. "go-short.link=127.0.0.1:8080,www.campuslibrary.org=127.0.0.1:8080".
# Lets the investigator reach the synthetic lab pages without editing the hosts file.
LAB_HOST_MAP: dict[str, str] = dict(
    item.split("=", 1) for item in os.environ.get("PHISHORA_LAB_HOSTS", "").split(",") if "=" in item)


def load_tuned() -> dict:
    """Return tuned values written by the training script (if present)."""
    path = MODEL_DIR / "risk_config.json"
    if path.exists():
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return {}


def get(name: str):
    """Look up a configuration value, preferring env override or tuned override."""
    if name == "PAGE_MODEL_TYPE" and os.environ.get("PHISHORA_PAGE_MODEL"):
        return os.environ["PHISHORA_PAGE_MODEL"].strip().lower()
    tuned = load_tuned()
    if name in tuned:
        return tuned[name]
    return globals()[name]
