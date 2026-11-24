"""Independent Verification of Issue 7: Robustness Transformations & Evaluation.

Strictly read-only evaluation: evaluates the 4 syntactic perturbation tests
on the 2,000 test URLs sampled in Stage 4, recording exact changed/unchanged counts,
probability shifts, semantic equivalence, and scope limitations.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import quote, urlparse, urlunparse

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import numpy as np
import pandas as pd

from phishora.features import DEPLOY_FEATURE_NAMES, extract_batch
from phishora.portable import load_xgb

DATA_DIR = ROOT / "3 Dataset" / "processed"
FINAL_DIR = ROOT / "experiments" / "phase_2" / "final_models"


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
    encoded_path = quote(p.path, safe="/")
    return urlunparse((p.scheme, p.netloc, encoded_path, p.params, p.query, p.fragment))


def verify_perturbation(model, urls: list[str], perturb_func, name: str, is_semantic_equiv: bool, description: str):
    perturbed_urls = [perturb_func(u) for u in urls]
    X_orig, ok1 = extract_batch(urls)
    X_pert, ok2 = extract_batch(perturbed_urls)
    valid = ok1 & ok2

    X_orig_mat = X_orig.loc[valid, DEPLOY_FEATURE_NAMES].values.astype(np.float32)
    X_pert_mat = X_pert.loc[valid, DEPLOY_FEATURE_NAMES].values.astype(np.float32)

    p_orig = model.predict_proba(X_orig_mat)[:, 1]
    p_pert = model.predict_proba(X_pert_mat)[:, 1]

    pred_orig = (p_orig >= 0.50).astype(int)
    pred_pert = (p_pert >= 0.50).astype(int)

    unchanged = int((pred_orig == pred_pert).sum())
    changed = int((pred_orig != pred_pert).sum())
    invariance_pct = (unchanged / len(pred_orig)) * 100.0

    prob_diff = np.abs(p_orig - p_pert)
    mean_shift = float(prob_diff.mean())
    max_shift = float(prob_diff.max())
    p95_shift = float(np.percentile(prob_diff, 95))

    return {
        "perturbation": name,
        "description": description,
        "sample_size": int(valid.sum()),
        "semantic_equivalence_preserved": is_semantic_equiv,
        "predictions_unchanged": unchanged,
        "predictions_changed": changed,
        "label_invariance_pct": invariance_pct,
        "mean_probability_shift": mean_shift,
        "p95_probability_shift": p95_shift,
        "max_probability_shift": max_shift
    }


def main():
    print("=" * 70)
    print("ISSUE 7 INDEPENDENT VERIFICATION: ROBUSTNESS")
    print("=" * 70)

    # Replicate exact 2,000 test sample from Stage 4
    df = pd.read_csv(DATA_DIR / "urls.csv.gz")
    te_df = df[df["split"] == "test"].reset_index(drop=True)
    legit_sample = te_df[te_df["label"] == 0].sample(1000, random_state=42)["url"].tolist()
    phish_sample = te_df[te_df["label"] == 1].sample(1000, random_state=42)["url"].tolist()
    test_urls = legit_sample + phish_sample

    model = load_xgb(FINAL_DIR / "url_model.json")

    suite = [
        ("Uppercase Scheme and Host", perturb_uppercase_scheme_host, True,
         "Normalizes scheme/host to uppercase; RFC 3986 specifies scheme and host are case-insensitive."),
        ("URL Path Percent Encoding", perturb_percent_encoding, True,
         "Standard percent-encoding of path characters (e.g. spaces, symbols) into %xx escape codes."),
        ("Trailing Slash Variation", perturb_trailing_slash, True,
         "Appends trailing slash if absent, removes if present; in practice many HTTP servers handle equivalently."),
        ("Benign Query Addition", perturb_benign_query, False,
         "Appends tracking parameters (?utm_source=...); modifies URL query structure and length features."),
    ]

    records = []
    for name, func, equiv, desc in suite:
        r = verify_perturbation(model, test_urls, func, name, equiv, desc)
        records.append(r)

    df_pert = pd.DataFrame(records)
    cols = [
        "perturbation", "semantic_equivalence_preserved", "predictions_unchanged",
        "predictions_changed", "label_invariance_pct", "mean_probability_shift", "max_probability_shift"
    ]
    print("\n--- ROBUSTNESS INDEPENDENT VERIFICATION TABLE ---")
    print(df_pert[cols].to_string(index=False))

    out_file = ROOT / "experiments" / "phase_2" / "final_verification" / "issue7_robustness_verification.json"
    with open(out_file, "w") as f:
        json.dump(records, f, indent=2)
    print(f"\nSaved Issue 7 verification to {out_file}")


if __name__ == "__main__":
    main()
