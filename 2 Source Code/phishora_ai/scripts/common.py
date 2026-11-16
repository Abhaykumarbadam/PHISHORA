"""Shared helpers for the experiment scripts."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishora.config import PROCESSED_DIR, RESULTS_DIR  # noqa: E402
from phishora.features import FEATURE_NAMES, extract_batch  # noqa: E402

CACHE = PROCESSED_DIR / "url_features_cache.npz"


def load_url_features(rebuild: bool = False):
    """Return (frame with url/label/source/split, X full-feature matrix, X_ext, ext frame)."""
    df = pd.read_csv(PROCESSED_DIR / "urls.csv.gz")
    ext = pd.read_csv(PROCESSED_DIR / "external_phishdb.csv.gz")
    if CACHE.exists() and not rebuild:
        z = np.load(CACHE, allow_pickle=False)
        if list(z["names"]) == FEATURE_NAMES and len(z["X"]) == len(df):
            return df, z["X"], z["Xe"], ext
    print("extracting URL features (first run only, ~2 minutes) ...")
    X, ok = extract_batch(df["url"])
    assert ok.all(), "processed URLs must all be valid"
    Xe, ok2 = extract_batch(ext["url"])
    assert ok2.all()
    np.savez_compressed(CACHE, X=X.values.astype(np.float32), Xe=Xe.values.astype(np.float32),
                        names=np.array(FEATURE_NAMES))
    return df, X.values.astype(np.float32), Xe.values.astype(np.float32), ext


def cols(names):
    return [FEATURE_NAMES.index(n) for n in names]


def write_json(obj, name: str) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with open(RESULTS_DIR / name, "w") as fh:
        json.dump(obj, fh, indent=2, default=float)
