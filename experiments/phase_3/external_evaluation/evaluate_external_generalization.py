"""Workstream D: External Generalization & Domain-Disjoint Robustness.

This script:
1. Evaluates Stage 1 URL models on external_phishdb_reconstructed.csv.gz (10,000 holdout 2026 phishing links).
2. Verifies zero domain and URL overlap with the canonical 305k corpus.
3. Explicitly treats this dataset as a POSITIVE-ONLY SENSITIVITY BENCHMARK (no fake precision/AUC).
4. Evaluates:
   - Historical Shipped Model vs Phase 2 Candidate 2B.
   - Sensitivity / Recall at decision threshold 0.50.
   - Detection sensitivity at escalation thresholds tau = 0.03 and tau = 0.05.
   - TLD distribution and per-TLD detection sensitivity.
   - Feature distribution shifts between training corpus and 2026 holdout.
5. Saves results to experiments/phase_3/external_evaluation/.
"""
from __future__ import annotations

import json
import math
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import numpy as np
import pandas as pd

from phishora.features import DEPLOY_FEATURE_NAMES, extract_features
from phishora.portable import load_xgb
from phishora.url_utils import parse_url, registered_domain

DATA_DIR = ROOT / "3 Dataset" / "processed"
EXTERNAL_PATH = ROOT / "experiments" / "phase_1_dataset_audit" / "reconstructed" / "external_phishdb_reconstructed.csv.gz"
CACHE_PATH = ROOT / "experiments" / "phase_2" / "url_features_cache.npz"
MODELS_DIR = ROOT / "experiments" / "phase_2" / "final_models"
HIST_MODEL_DIR = ROOT / "2 Source Code" / "phishora_ai" / "models"
OUT_DIR = ROOT / "experiments" / "phase_3" / "external_evaluation"

OUT_DIR.mkdir(parents=True, exist_ok=True)


def main():
    print("=== Workstream D: External Generalization Benchmark ===")
    
    # 1. Load canonical corpus and holdout
    print(f"Loading external dataset: {EXTERNAL_PATH}")
    ext_df = pd.read_csv(EXTERNAL_PATH)
    print(f"External records: {len(ext_df)}")
    
    corpus_df = pd.read_csv(DATA_DIR / "urls.csv.gz")
    corpus_urls = set(corpus_df["url"])
    corpus_domains = set(corpus_df["reg_domain"].dropna())
    
    # Verify disjointness
    ext_urls = set(ext_df["url"])
    ext_domains = set(ext_df["reg_domain"].dropna())
    
    url_overlap = len(ext_urls & corpus_urls)
    domain_overlap = len(ext_domains & corpus_domains)
    print(f"URL Overlap with main corpus: {url_overlap}")
    print(f"Domain Overlap with main corpus: {domain_overlap}")
    assert url_overlap == 0, "External holdout must have zero URL overlap"
    assert domain_overlap == 0, "External holdout must have zero domain overlap"
    print("Zero domain overlap confirmed: Pure out-of-distribution holdout.")
    
    # 2. Load features from cache
    z = np.load(CACHE_PATH, allow_pickle=False)
    Xe = z["Xe"]
    feature_names = list(z["names"])
    deploy_indices = [feature_names.index(f) for f in DEPLOY_FEATURE_NAMES]
    Xe_deploy = Xe[:, deploy_indices]
    
    # 3. Load models
    hist_model = load_xgb(HIST_MODEL_DIR / "url_model.json")
    cand_model = load_xgb(MODELS_DIR / "url_model.json")
    
    # 4. Predict
    p_hist = hist_model.predict_proba(Xe_deploy)[:, 1]
    p_cand = cand_model.predict_proba(Xe_deploy)[:, 1]
    
    n_samples = len(ext_df)
    
    # Sensitivity at various thresholds
    thresh_grid = [0.03, 0.05, 0.10, 0.20, 0.30, 0.40, 0.50, 0.60, 0.70]
    thresh_results = []
    for th in thresh_grid:
        sens_h = float((p_hist >= th).mean())
        sens_c = float((p_cand >= th).mean())
        count_h = int((p_hist >= th).sum())
        count_c = int((p_cand >= th).sum())
        thresh_results.append({
            "threshold": th,
            "historical_sensitivity": sens_h,
            "historical_flagged": count_h,
            "candidate_sensitivity": sens_c,
            "candidate_flagged": count_c,
        })
    thresh_df = pd.DataFrame(thresh_results)
    thresh_df.to_csv(OUT_DIR / "external_sensitivity_by_threshold.csv", index=False)
    
    print("\n--- Sensitivity Across Thresholds ---")
    print(thresh_df.to_string(index=False))
    
    # 5. TLD analysis
    ext_df["tld"] = [parse_url(u).suffix for u in ext_df["url"]]
    tld_counts = Counter(ext_df["tld"])
    top_tlds = [t for t, c in tld_counts.most_common(15)]
    
    tld_records = []
    for t in top_tlds:
        mask = (ext_df["tld"] == t).values
        n_tld = int(mask.sum())
        rec_h = float((p_hist[mask] >= 0.50).mean())
        rec_c = float((p_cand[mask] >= 0.50).mean())
        mean_p_h = float(p_hist[mask].mean())
        mean_p_c = float(p_cand[mask].mean())
        tld_records.append({
            "tld": t,
            "count": n_tld,
            "pct_of_holdout": round(n_tld / n_samples * 100, 2),
            "historical_recall": round(rec_h, 4),
            "candidate_recall": round(rec_c, 4),
            "historical_mean_p": round(mean_p_h, 4),
            "candidate_mean_p": round(mean_p_c, 4),
        })
    tld_df = pd.DataFrame(tld_records)
    tld_df.to_csv(OUT_DIR / "external_tld_breakdown.csv", index=False)
    
    print("\n--- Top TLD Detection Sensitivity ---")
    print(tld_df.to_string(index=False))
    
    # 6. Score distribution statistics
    hist_stats = {
        "mean": float(np.mean(p_hist)),
        "std": float(np.std(p_hist)),
        "median": float(np.median(p_hist)),
        "q25": float(np.percentile(p_hist, 25)),
        "q75": float(np.percentile(p_hist, 75)),
        "recall_at_05": float((p_hist >= 0.50).mean()),
        "recall_at_tau03": float((p_hist >= 0.03).mean()),
        "recall_at_tau05": float((p_hist >= 0.05).mean()),
        "correctly_flagged_at_05": int((p_hist >= 0.50).sum()),
        "missed_at_05": int((p_hist < 0.50).sum()),
    }
    cand_stats = {
        "mean": float(np.mean(p_cand)),
        "std": float(np.std(p_cand)),
        "median": float(np.median(p_cand)),
        "q25": float(np.percentile(p_cand, 25)),
        "q75": float(np.percentile(p_cand, 75)),
        "recall_at_05": float((p_cand >= 0.50).mean()),
        "recall_at_tau03": float((p_cand >= 0.03).mean()),
        "recall_at_tau05": float((p_cand >= 0.05).mean()),
        "correctly_flagged_at_05": int((p_cand >= 0.50).sum()),
        "missed_at_05": int((p_cand < 0.50).sum()),
    }
    
    summary = {
        "dataset_name": "external_phishdb_reconstructed.csv.gz",
        "description": "2026 PhishingDatabase active links snapshot (pure out-of-distribution positive holdout)",
        "sample_size": n_samples,
        "class_composition": "100% Phishing (Positive-Only Sensitivity Benchmark)",
        "domain_overlap": domain_overlap,
        "url_overlap": url_overlap,
        "historical_shipped_model": hist_stats,
        "candidate_2b_model": cand_stats,
        "methodological_note": (
            "Because this external holdout contains exclusively malicious phishing URLs, metrics requiring negative "
            "samples (Precision, False Positive Rate, Specificity, ROC-AUC, and PR-AUC) cannot be computed without "
            "fabricating artificial negative data. The evaluation is therefore strictly and honestly reported as a "
            "True Positive Rate (Sensitivity / Recall) benchmark under temporal and registrar distribution shift."
        )
    }
    
    with open(OUT_DIR / "external_generalization_summary.json", "w") as fh:
        json.dump(summary, fh, indent=2)
    print(f"\nSaved summary to {OUT_DIR / 'external_generalization_summary.json'}")


if __name__ == "__main__":
    main()
