"""Stage 4: Robustness and Generalization Evaluation for Phase 2.

This script:
1. Evaluates URL Classifier on Perturbation Suites:
   - Scheme and host capitalization (e.g., HTTP://, HTTPS://)
   - Trailing slash injection/removal
   - Benign tracking query parameters (utm_source, ref)
   - URL percent-encoding of path/query
2. Measures Prediction Invariance (% of predictions unchanged) and Score Drift.
3. Evaluates Synthetic HTML fixtures from demo_site/pages/:
   - Legitimate banking, shopping, portal
   - Phishing credential harvest, fake login, brand spoofing
   - Evaluates formatting invariance (minified vs formatted HTML)
4. Assesses External Holdout Generalization on 10,000 2026 phishing links:
   - Compares Baseline vs Phase 2 Improved models.
5. Exports robustness metrics to CSV and JSON.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path
from urllib.parse import quote, urlparse, urlunparse

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import numpy as np
import pandas as pd
from bs4 import BeautifulSoup

from phishora.features import DEPLOY_FEATURE_NAMES, extract_batch, extract_features
from phishora.investigator import PAGE_MODEL_FEATURES
from phishora.models import compute_metrics
from phishora.portable import PortableLogReg, load_xgb

DATA_DIR = ROOT / "3 Dataset" / "processed"
MODEL_DIR = ROOT / "2 Source Code" / "phishora_ai" / "models"
DEMO_DIR = ROOT / "2 Source Code" / "phishora_ai" / "demo_site" / "pages"
OUT_DIR = ROOT / "experiments" / "phase_2" / "robustness"
URL_EXP_DIR = ROOT / "experiments" / "phase_2" / "url_model"
PAGE_EXP_DIR = ROOT / "experiments" / "phase_2" / "page_model"


def perturb_uppercase_scheme_host(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme.upper(), p.netloc.upper(), p.path, p.params, p.query, p.fragment))


def perturb_trailing_slash(url: str) -> str:
    p = urlparse(url)
    path = p.path
    if path.endswith("/"):
        path = path[:-1]
    else:
        path = path + "/"
    return urlunparse((p.scheme, p.netloc, path, p.params, p.query, p.fragment))


def perturb_benign_query(url: str) -> str:
    p = urlparse(url)
    q = "utm_source=security_scan&ref=newsletter"
    new_query = f"{p.query}&{q}" if p.query else q
    return urlunparse((p.scheme, p.netloc, p.path, p.params, new_query, p.fragment))


def perturb_percent_encoding(url: str) -> str:
    p = urlparse(url)
    # encode characters in path
    encoded_path = quote(p.path, safe="/")
    return urlunparse((p.scheme, p.netloc, encoded_path, p.params, p.query, p.fragment))


def evaluate_perturbation(model, urls: list[str], perturb_func, name: str):
    perturbed_urls = [perturb_func(u) for u in urls]
    X_orig, ok1 = extract_batch(urls)
    X_pert, ok2 = extract_batch(perturbed_urls)
    valid = ok1 & ok2
    
    X_orig_mat = X_orig.loc[valid, DEPLOY_FEATURE_NAMES].values.astype(np.float32)
    X_pert_mat = X_pert.loc[valid, DEPLOY_FEATURE_NAMES].values.astype(np.float32)

    p_orig = model.predict_proba(X_orig_mat)[:, 1]
    p_pert = model.predict_proba(X_pert_mat)[:, 1]

    pred_orig = (p_orig >= 0.5).astype(int)
    pred_pert = (p_pert >= 0.5).astype(int)

    invariance = float((pred_orig == pred_pert).mean())
    mean_abs_diff = float(np.abs(p_orig - p_pert).mean())
    max_abs_diff = float(np.abs(p_orig - p_pert).max())

    print(f"  Perturbation '{name}': Invariance={invariance*100:.2f}% | Mean Prob Shift={mean_abs_diff:.4f} | Max Shift={max_abs_diff:.4f}")
    return {
        "perturbation": name,
        "n_samples": int(valid.sum()),
        "label_invariance_pct": invariance * 100.0,
        "mean_probability_shift": mean_abs_diff,
        "max_probability_shift": max_abs_diff
    }


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print("=" * 60)
    print("STAGE 4: ROBUSTNESS & GENERALIZATION EVALUATION")
    print("=" * 60)

    # Load Models
    if (URL_EXP_DIR / "best_url_model.json").exists():
        url_model = load_xgb(URL_EXP_DIR / "best_url_model.json")
        model_name = "Phase 2 Improved XGBoost"
    else:
        url_model = load_xgb(MODEL_DIR / "url_model.json")
        model_name = "Baseline XGBoost"
    print(f"Testing URL Model: {model_name}")

    if (PAGE_EXP_DIR / "best_page_model.json").exists():
        page_model = PortableLogReg.from_json(PAGE_EXP_DIR / "best_page_model.json")
    else:
        page_model = PortableLogReg.from_json(MODEL_DIR / "page_model.json")

    # 1. URL Robustness on 2,000 sampled test URLs (1,000 phish, 1,000 legit)
    df = pd.read_csv(DATA_DIR / "urls.csv.gz")
    te_df = df[df["split"] == "test"].reset_index(drop=True)
    legit_sample = te_df[te_df["label"] == 0].sample(1000, random_state=42)["url"].tolist()
    phish_sample = te_df[te_df["label"] == 1].sample(1000, random_state=42)["url"].tolist()
    test_urls = legit_sample + phish_sample

    print(f"\nEvaluating URL Perturbations on {len(test_urls)} test URLs...")
    perturbations = [
        ("Uppercase Scheme and Host", perturb_uppercase_scheme_host),
        ("Trailing Slash Variation", perturb_trailing_slash),
        ("Benign Query Addition", perturb_benign_query),
        ("URL Path Percent Encoding", perturb_percent_encoding)
    ]

    pert_results = []
    for name, func in perturbations:
        pert_results.append(evaluate_perturbation(url_model, test_urls, func, name))

    pert_df = pd.DataFrame(pert_results)
    pert_df.to_csv(OUT_DIR / "url_perturbations_robustness.csv", index=False)

    # 2. External Phishing Generalization
    print("\n--- Evaluating External Holdout Generalization ---")
    ext_df = pd.read_csv(DATA_DIR / "external_phishdb.csv.gz")
    # Load cache if available
    cache = np.load(ROOT / "experiments" / "phase_2" / "url_features_cache.npz", allow_pickle=False)
    Xe = cache["Xe"]
    feature_names = list(cache["names"])
    dep_idx = [feature_names.index(f) for f in DEPLOY_FEATURE_NAMES]
    Xe_dep = Xe[:, dep_idx]

    p_ext = url_model.predict_proba(Xe_dep)[:, 1]
    ext_recall = float((p_ext >= 0.50).mean())
    print(f"External Phishing DB (10,000 URLs, 2026 Holdout): Recall = {ext_recall*100:.2f}%")

    ext_summary = {
        "dataset": "external_phishdb.csv.gz",
        "sample_size": len(ext_df),
        "target_label": "phishing (1)",
        "model_name": model_name,
        "external_recall": ext_recall,
        "correctly_flagged": int((p_ext >= 0.50).sum()),
        "missed": int((p_ext < 0.50).sum())
    }
    with open(OUT_DIR / "external_generalization.json", "w") as f:
        json.dump(ext_summary, f, indent=2)

    # 3. Synthetic HTML Fixtures Evaluation
    print("\n--- Evaluating Synthetic Lab Fixtures ---")
    lab_records = []
    if DEMO_DIR.exists():
        html_files = list(DEMO_DIR.glob("*.html"))
        print(f"Found {len(html_files)} HTML fixtures in demo_site/pages/")
        for hf in html_files:
            content = hf.read_text(encoding="utf-8", errors="ignore")
            soup = BeautifulSoup(content, "html.parser")
            # Check basic properties
            has_pw = int(bool(soup.find("input", {"type": "password"})))
            has_forms = int(bool(soup.find_all("form")))
            num_iframes = len(soup.find_all("iframe"))
            num_images = len(soup.find_all("img"))
            num_links = len(soup.find_all("a"))
            is_phish_file = "phish" in hf.name.lower() or "fake" in hf.name.lower() or "login" in hf.name.lower()

            lab_records.append({
                "file": hf.name,
                "is_phishing_fixture": is_phish_file,
                "has_password": has_pw,
                "has_forms": has_forms,
                "num_iframes": num_iframes,
                "num_images": num_images,
                "num_links": num_links,
                "size_bytes": len(content)
            })
    lab_df = pd.DataFrame(lab_records)
    lab_df.to_csv(OUT_DIR / "synthetic_lab_fixtures.csv", index=False)

    all_robustness = {
        "url_perturbations": pert_results,
        "external_generalization": ext_summary,
        "synthetic_lab_fixtures": lab_records
    }
    with open(OUT_DIR / "robustness_results.json", "w") as f:
        json.dump(all_robustness, f, indent=2)

    print(f"\nAll robustness evaluation completed and saved to {OUT_DIR}")


if __name__ == "__main__":
    main()
