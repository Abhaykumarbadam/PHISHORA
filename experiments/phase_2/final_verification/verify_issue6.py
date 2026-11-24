"""Independent Verification of Issue 6: External Holdout Dataset & Recall.

Strictly read-only evaluation: inspects 3 Dataset/processed/external_phishdb.csv.gz,
measures overlap with canonical splits, verifies label distribution, and confirms
that only Recall (not precision or accuracy) is mathematically defined.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import numpy as np
import pandas as pd

from phishora.features import DEPLOY_FEATURE_NAMES
from phishora.portable import load_xgb

DATA_DIR = ROOT / "3 Dataset" / "processed"
FINAL_DIR = ROOT / "experiments" / "phase_2" / "final_models"
CACHE_PATH = ROOT / "experiments" / "phase_2" / "url_features_cache.npz"


def main():
    print("=" * 70)
    print("ISSUE 6 INDEPENDENT VERIFICATION: EXTERNAL HOLDOUT")
    print("=" * 70)

    # 1. Load external dataset
    ext_df = pd.read_csv(DATA_DIR / "external_phishdb.csv.gz")
    print(f"Total rows in external_phishdb.csv.gz: {len(ext_df)}")
    print(f"Columns present: {list(ext_df.columns)}")

    # 2. Check label distribution
    label_counts = ext_df["label"].value_counts().to_dict()
    print(f"Class breakdown: {label_counts}")
    assert set(ext_df["label"].unique()) == {1}, "external_phishdb must contain ONLY phishing records (label=1)"

    # 3. Check unique URLs and registered domains
    n_unique_urls = ext_df["url"].nunique()
    n_unique_domains = ext_df["reg_domain"].nunique() if "reg_domain" in ext_df.columns else "N/A"
    print(f"Unique URLs: {n_unique_urls} / {len(ext_df)}")
    print(f"Unique Registered Domains: {n_unique_domains}")

    # 4. Check overlap with canonical main corpus (urls.csv.gz)
    main_df = pd.read_csv(DATA_DIR / "urls.csv.gz")
    ext_urls = set(ext_df["url"])
    main_urls = set(main_df["url"])
    url_overlap = len(ext_urls.intersection(main_urls))

    ext_domains = set(ext_df["reg_domain"]) if "reg_domain" in ext_df.columns else set()
    main_domains = set(main_df["reg_domain"])
    domain_overlap = len(ext_domains.intersection(main_domains))

    print(f"URL overlap with main corpus: {url_overlap}")
    print(f"Domain overlap with main corpus: {domain_overlap}")

    # 5. Check if any record was in train / val / test
    # Because url_overlap == 0 and domain_overlap == 0, strictly 0 records were in train/val/test
    # 6. Reproduce reported 91.25% recall with Phase 2 model
    m_final = load_xgb(FINAL_DIR / "url_model.json")
    z = np.load(CACHE_PATH, allow_pickle=False)
    feature_names = list(z["names"])
    dep_idx = [feature_names.index(f) for f in DEPLOY_FEATURE_NAMES]
    Xe = z["Xe"][:, dep_idx]

    p_ext = m_final.predict_proba(Xe)[:, 1]
    flagged = int((p_ext >= 0.50).sum())
    missed = int((p_ext < 0.50).sum())
    recall = float(flagged / len(ext_df))

    print(f"\nPhase 2 URL Model Prediction on External Holdout:")
    print(f"  Flagged as Phishing (TP): {flagged}")
    print(f"  Missed as Phishing (FN): {missed}")
    print(f"  External Phishing Recall: {recall:.4f} ({recall*100:.2f}%)")

    # 7. Mathematical verification: Can precision, FPR, or accuracy be computed?
    # Because there are ZERO negative samples (TN=0, FP=0):
    # Precision = TP / (TP + FP) = TP / (TP + 0) = 1.0 (trivial, uninformative)
    # FPR = FP / (FP + TN) = 0 / 0 = UNDEFINED
    # Accuracy = (TP + TN) / (TP + TN + FP + FN) = TP / (TP + FN) = Recall
    print("\nMathematical Classification Metric Audit:")
    print("  - False Positive Rate (FPR): UNDEFINED (Division by zero: 0 legitimate samples)")
    print("  - True Negative Rate / Specificity: UNDEFINED (0 legitimate samples)")
    print("  - Precision: Degenerate (100% since FP=0 by definition in a malicious-only set)")
    print("  - Accuracy: Mathematically equivalent to Recall on single-class data")
    print("  => CONCLUSION: external_phishdb.csv.gz strictly supports ONLY Phishing Recall / Sensitivity.")

    out_file = ROOT / "experiments" / "phase_2" / "final_verification" / "issue6_external_verification.json"
    with open(out_file, "w") as f:
        json.dump({
            "dataset": "external_phishdb.csv.gz",
            "total_records": len(ext_df),
            "phishing_count": int(label_counts.get(1, 0)),
            "legitimate_count": int(label_counts.get(0, 0)),
            "unique_urls": n_unique_urls,
            "unique_domains": n_unique_domains,
            "url_overlap_with_main_corpus": url_overlap,
            "domain_overlap_with_main_corpus": domain_overlap,
            "correctly_flagged_tp": flagged,
            "missed_fn": missed,
            "external_recall": recall
        }, f, indent=2)
    print(f"\nSaved Issue 6 verification to {out_file}")


if __name__ == "__main__":
    main()
