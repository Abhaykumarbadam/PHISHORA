"""Phase C: Comprehensive, isolated evaluation of Stage 2 page_model_xgb.json vs Production LogReg.

All outputs are written strictly inside experiments/phase_c_page_model/.
No production models, pipelines, or datasets are modified.
"""
from __future__ import annotations

import json
import math
import os
import sys
import tempfile
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import psutil
from scipy.stats import spearmanr
from sklearn.metrics import (brier_score_loss, classification_report,
                             confusion_matrix, precision_recall_curve,
                             roc_curve)

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

from phishora.explain import tree_shap_xgb  # noqa: E402
from phishora.investigator import (FORMATTING_FEATURES, PAGE_FEATURE_NAMES,  # noqa: E402
                                   PAGE_MODEL_FEATURES, analyse_html,
                                   page_vector)
from phishora.models import compute_metrics  # noqa: E402
from phishora.portable import PortableLogReg, load_xgb  # noqa: E402
from phishora.url_utils import registered_domain  # noqa: E402

OUT_DIR = Path(__file__).resolve().parent
FIG_DIR = OUT_DIR / "figures"
DATA_DIR = ROOT / "3 Dataset" / "processed"
PROD_LR_PATH = ROOT / "2 Source Code" / "phishora_ai" / "models" / "page_model.json"
PROD_URL_PATH = ROOT / "2 Source Code" / "phishora_ai" / "models" / "url_model.json"
CAND_XGB_PATH = ROOT / "experiments" / "phase_2" / "final_models" / "page_model_xgb.json"
CACHE_PATH = ROOT / "experiments" / "phase_2" / "url_features_cache.npz"
LIVE_B1_PATH = ROOT / "2 Source Code" / "phishora_ai" / "results" / "live_batch1.csv"
LIVE_B2_PATH = ROOT / "2 Source Code" / "phishora_ai" / "results" / "live_batch2.csv"
DEMO_PAGES_DIR = ROOT / "2 Source Code" / "phishora_ai" / "demo_site" / "pages"
SPA_FIXTURES_DIR = ROOT / "experiments" / "phase_3" / "dynamic_rendering" / "fixtures"


def expected_calibration_error(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> tuple[float, list[dict]]:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    bin_rows = []
    for i in range(n_bins):
        lo, hi = float(bins[i]), float(bins[i + 1])
        mask = (y_prob >= lo) & (y_prob < hi) if i < n_bins - 1 else (y_prob >= lo) & (y_prob <= hi)
        cnt = int(mask.sum())
        if cnt > 0:
            acc = float(y_true[mask].mean())
            conf = float(y_prob[mask].mean())
            ece += (cnt / n) * abs(acc - conf)
            bin_rows.append({"bin": f"[{lo:.1f},{hi:.1f}]", "count": cnt, "empirical_pos_rate": round(acc, 4), "mean_pred_prob": round(conf, 4)})
        else:
            bin_rows.append({"bin": f"[{lo:.1f},{hi:.1f}]", "count": 0, "empirical_pos_rate": None, "mean_pred_prob": None})
    return float(ece), bin_rows


def load_xgb_stripped_base_score(path: Path):
    d = json.loads(path.read_text(encoding="utf-8"))
    d["learner"]["learner_model_param"]["base_score"] = str(d["learner"]["learner_model_param"]["base_score"]).strip("[]")
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(d, tf)
        tpath = Path(tf.name)
    try:
        return load_xgb(tpath)
    finally:
        tpath.unlink(missing_ok=True)


def audit_dataset_and_leakage(pg_df: pd.DataFrame) -> dict:
    pg_df = pg_df.copy()
    pg_df["reg_domain"] = pg_df["url"].map(registered_domain)

    splits = {}
    for sp in ("train", "val", "test"):
        sub = pg_df[pg_df["split"] == sp]
        splits[sp] = {
            "total": int(len(sub)),
            "benign": int((sub["label"] == 0).sum()),
            "phishing": int((sub["label"] == 1).sum()),
            "phishing_pct": round(float((sub["label"] == 1).mean() * 100), 2),
            "unique_urls": int(sub["url"].nunique()),
            "unique_domains": int(sub["reg_domain"].nunique()),
        }

    tr_dom = set(pg_df.loc[pg_df["split"] == "train", "reg_domain"])
    va_dom = set(pg_df.loc[pg_df["split"] == "val", "reg_domain"])
    te_dom = set(pg_df.loc[pg_df["split"] == "test", "reg_domain"])

    # Exact 25-feature DOM vector collision check across train and test
    tr_sub = pg_df[pg_df["split"] == "train"]
    te_sub = pg_df[pg_df["split"] == "test"]
    tr_vecs = {tuple(row) for row in tr_sub[PAGE_MODEL_FEATURES].to_numpy()}
    te_vecs_list = [tuple(row) for row in te_sub[PAGE_MODEL_FEATURES].to_numpy()]
    te_in_tr = np.array([v in tr_vecs for v in te_vecs_list], dtype=bool)
    te_unique_vecs = len(set(te_vecs_list))

    # Label conflict check among colliding exact vectors
    tr_vec_labels: dict[tuple, set[int]] = {}
    for row, lbl in zip(tr_sub[PAGE_MODEL_FEATURES].to_numpy(), tr_sub["label"].to_numpy()):
        tr_vec_labels.setdefault(tuple(row), set()).add(int(lbl))
    pure_match = sum(1 for v, lbl in zip(te_vecs_list, te_sub["label"].to_numpy()) if v in tr_vec_labels and tr_vec_labels[v] == {int(lbl)})
    mixed_or_diff = int(te_in_tr.sum()) - pure_match

    return {
        "total_rows": int(len(pg_df)),
        "unique_urls": int(pg_df["url"].nunique()),
        "duplicate_urls": int(len(pg_df) - pg_df["url"].nunique()),
        "unique_domains": int(pg_df["reg_domain"].nunique()),
        "splits": splits,
        "domain_overlaps": {
            "train_val": len(tr_dom & va_dom),
            "train_test": len(tr_dom & te_dom),
            "val_test": len(va_dom & te_dom),
        },
        "url_overlaps": {
            "train_test": len(set(tr_sub["url"]) & set(te_sub["url"])),
        },
        "exact_25feat_dom_vector_overlap": {
            "train_unique_vectors": len(tr_vecs),
            "test_unique_vectors": te_unique_vecs,
            "test_rows_exact_match_in_train": int(te_in_tr.sum()),
            "test_rows_exact_match_pct": round(float(te_in_tr.mean() * 100), 2),
            "test_rows_unseen_vectors": int((~te_in_tr).sum()),
            "exact_match_same_pure_label": pure_match,
            "exact_match_mixed_or_flipped_label": mixed_or_diff,
            "benign_overlap_pct": round(float(te_in_tr[te_sub["label"].values == 0].mean() * 100), 2),
            "phishing_overlap_pct": round(float(te_in_tr[te_sub["label"].values == 1].mean() * 100), 2),
        },
        "te_unseen_mask": te_in_tr,  # stripped before JSON dump
    }


def audit_features(pg_df: pd.DataFrame) -> dict:
    lr_json = json.loads(PROD_LR_PATH.read_text(encoding="utf-8"))
    xgb_json = json.loads(CAND_XGB_PATH.read_text(encoding="utf-8"))
    table = []
    for i, f in enumerate(PAGE_MODEL_FEATURES):
        col = pg_df[f]
        uniq = set(col.unique())
        is_bin = uniq.issubset({0, 1, 0.0, 1.0})
        table.append({
            "index": i, "feature": f,
            "type": "binary" if is_bin else ("float" if f == "domain_title_match" else "count"),
            "min": float(col.min()), "max": float(col.max()), "nulls": int(col.isna().sum()),
            "lr_index": lr_json["features"].index(f),
        })
    return {
        "feature_count": len(PAGE_MODEL_FEATURES),
        "excluded_formatting_features": list(FORMATTING_FEATURES),
        "lr_features_exact_match": lr_json["features"] == PAGE_MODEL_FEATURES,
        "xgb_num_feature_booster": int(xgb_json["learner"]["learner_model_param"]["num_feature"]),
        "xgb_base_score_raw": xgb_json["learner"]["learner_model_param"]["base_score"],
        "lr_preprocessing": "log1p(clip(X,0)) + StandardScaler (built into PortableLogReg)",
        "xgb_preprocessing": "raw float32 (no log1p/scaling)",
        "feature_table": table,
    }


def eval_metrics_bundle(y_true: np.ndarray, p: np.ndarray) -> dict:
    m = compute_metrics(y_true, p, threshold=0.50)
    ece, bins = expected_calibration_error(y_true, p)
    return {
        **m.as_dict(),
        "brier": float(brier_score_loss(y_true, p)),
        "ece": ece,
        "calibration_bins": bins,
    }


def benchmark_performance(lr_model: PortableLogReg, xgb_path: Path, X_sample: np.ndarray) -> dict:
    proc = psutil.Process(os.getpid())

    # Load LR
    lr_loads = []
    rss0 = proc.memory_info().rss
    for _ in range(10):
        t0 = time.perf_counter()
        _m_lr = PortableLogReg.from_json(PROD_LR_PATH)
        lr_loads.append((time.perf_counter() - t0) * 1000)
    rss1 = proc.memory_info().rss

    # Load XGB
    xgb_loads = []
    rss2 = proc.memory_info().rss
    for _ in range(5):
        t0 = time.perf_counter()
        m_xgb = load_xgb(xgb_path)
        xgb_loads.append((time.perf_counter() - t0) * 1000)
    rss3 = proc.memory_info().rss

    # Warm-up
    t0 = time.perf_counter()
    _ = lr_model.predict_proba(X_sample[:1])
    lr_warm = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    _ = m_xgb.predict_proba(X_sample[:1])
    xgb_warm = (time.perf_counter() - t0) * 1000

    # Single inference (1,000 samples)
    lr_inf, xgb_inf = [], []
    for i in range(1000):
        row = X_sample[i:i + 1]
        t0 = time.perf_counter()
        _ = lr_model.predict_proba(row)
        lr_inf.append((time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter()
        _ = m_xgb.predict_proba(row)
        xgb_inf.append((time.perf_counter() - t0) * 1000)

    # Inference + SHAP (500 samples)
    lr_shap, xgb_shap = [], []
    for i in range(500):
        row = X_sample[i:i + 1]
        t0 = time.perf_counter()
        _ = lr_model.predict_proba(row)
        _ = lr_model.contributions(row)
        lr_shap.append((time.perf_counter() - t0) * 1000)
        t0 = time.perf_counter()
        _ = m_xgb.predict_proba(row)
        _ = tree_shap_xgb(m_xgb, row)
        xgb_shap.append((time.perf_counter() - t0) * 1000)

    raw_xgb = json.loads(xgb_path.read_text(encoding="utf-8"))
    trees = raw_xgb["learner"]["gradient_booster"]["model"]["trees"]
    nodes = sum(len(t["left_children"]) for t in trees)

    return {
        "logreg": {
            "file_size_bytes": int(PROD_LR_PATH.stat().st_size),
            "load_ms_median": round(float(np.median(lr_loads)), 3),
            "warmup_ms": round(lr_warm, 4),
            "rss_delta_mb": round((rss1 - rss0) / (1024 * 1024), 3),
            "single_inf_mean_ms": round(float(np.mean(lr_inf)), 4),
            "single_inf_median_ms": round(float(np.median(lr_inf)), 4),
            "single_inf_p95_ms": round(float(np.percentile(lr_inf, 95)), 4),
            "single_inf_plus_shap_mean_ms": round(float(np.mean(lr_shap)), 4),
            "single_inf_plus_shap_median_ms": round(float(np.median(lr_shap)), 4),
            "single_inf_plus_shap_p95_ms": round(float(np.percentile(lr_shap, 95)), 4),
        },
        "xgboost": {
            "file_size_bytes": int(xgb_path.stat().st_size),
            "num_trees": len(trees),
            "total_nodes": int(nodes),
            "load_ms_median": round(float(np.median(xgb_loads)), 2),
            "warmup_ms": round(xgb_warm, 4),
            "rss_delta_mb": round((rss3 - rss2) / (1024 * 1024), 2),
            "single_inf_mean_ms": round(float(np.mean(xgb_inf)), 4),
            "single_inf_median_ms": round(float(np.median(xgb_inf)), 4),
            "single_inf_p95_ms": round(float(np.percentile(xgb_inf, 95)), 4),
            "single_inf_plus_shap_mean_ms": round(float(np.mean(xgb_shap)), 4),
            "single_inf_plus_shap_median_ms": round(float(np.median(xgb_shap)), 4),
            "single_inf_plus_shap_p95_ms": round(float(np.percentile(xgb_shap, 95)), 4),
        },
    }


def evaluate_live_websites(lr_model, xgb_raw, xgb_fixed) -> dict:
    b1 = pd.read_csv(LIVE_B1_PATH)
    b2 = pd.read_csv(LIVE_B2_PATH)
    live = pd.concat([b1.assign(batch="batch1"), b2.assign(batch="batch2")], ignore_index=True)
    live = live[(live["fetched"] == True) & (live["reliable"] == True)].copy()  # noqa: E712
    cols = [f"pf_{f}" for f in PAGE_MODEL_FEATURES]
    X_live = live[cols].to_numpy(dtype=np.float32)

    p_lr = lr_model.predict_proba(X_live)[:, 1]
    p_xr = xgb_raw.predict_proba(X_live)[:, 1]
    p_xf = xgb_fixed.predict_proba(X_live)[:, 1]

    out = {"total_reliable_live_pages": int(len(live)), "groups": {}}
    for grp, sub_idx in [("ALL_RELIABLE", np.ones(len(live), dtype=bool)),
                         ("PhiUSIIL legitimate home pages", (live["group"] == "PhiUSIIL legitimate home pages").values),
                         ("Curated legitimate deep links (UNSEEN)", (live["group"] == "Curated legitimate deep links").values)]:
        n = int(sub_idx.sum())
        out["groups"][grp] = {
            "n": n,
            "lr_fp_ge_050": int((p_lr[sub_idx] >= 0.50).sum()),
            "lr_fpr": round(float((p_lr[sub_idx] >= 0.50).mean()), 4),
            "xgb_as_shipped_fp_ge_050": int((p_xr[sub_idx] >= 0.50).sum()),
            "xgb_as_shipped_fpr": round(float((p_xr[sub_idx] >= 0.50).mean()), 4),
            "xgb_fixed_base_fp_ge_050": int((p_xf[sub_idx] >= 0.50).sum()),
            "xgb_fixed_base_fpr": round(float((p_xf[sub_idx] >= 0.50).mean()), 4),
            "lr_mean_prob": round(float(p_lr[sub_idx].mean()), 4),
            "xgb_fixed_mean_prob": round(float(p_xf[sub_idx].mean()), 4),
        }
    return out


def evaluate_fixtures(lr_model, xgb_raw, xgb_fixed) -> list[dict]:
    cases = [
        (DEMO_PAGES_DIR / "library.html", "http://www.campuslibrary.org/", "benign"),
        (DEMO_PAGES_DIR / "brand_login.html", "http://secure-paypa1-login.xyz/signin/verify.php", "phishing"),
        (DEMO_PAGES_DIR / "clean_url_bad_page.html", "http://www.northwind-traders.com/account/", "phishing"),
        (DEMO_PAGES_DIR / "obfuscated.html", "http://account-verify-update.top/", "phishing"),
        (SPA_FIXTURES_DIR / "static_legitimate_library.html", "http://www.example-domain.org/app", "benign"),
        (SPA_FIXTURES_DIR / "static_phishing_login.html", "http://www.example-domain.org/app", "phishing"),
    ]
    rows = []
    for path, url, truth in cases:
        feats, _, _, _ = analyse_html(path.read_text(encoding="utf-8"), url)
        x = np.array([page_vector(feats, PAGE_MODEL_FEATURES)], dtype=np.float32)
        rows.append({
            "fixture": path.name, "truth": truth,
            "p_lr": round(float(lr_model.predict_proba(x)[0, 1]), 4),
            "p_xgb_as_shipped": round(float(xgb_raw.predict_proba(x)[0, 1]), 4),
            "p_xgb_fixed_base": round(float(xgb_fixed.predict_proba(x)[0, 1]), 4),
        })
    return rows


def make_plots(y_te: np.ndarray, p_lr: np.ndarray, p_xr: np.ndarray, p_xf: np.ndarray,
               bins_lr: list[dict], bins_xr: list[dict], bins_xf: list[dict]) -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.size": 10, "savefig.dpi": 180, "savefig.bbox": "tight"})

    # Calibration curve
    fig, ax = plt.subplots(figsize=(6.0, 4.6))
    ax.plot([0, 1], [0, 1], "k:", label="Perfect calibration")
    for label, bins, style in [
        ("Production LogReg (C=1.0)", bins_lr, "o-"),
        ("XGBoost Page (As-Shipped XGB 3.0.5)", bins_xr, "s--"),
        ("XGBoost Page (Fixed base_score)", bins_xf, "^-."),
    ]:
        xs = [b["mean_pred_prob"] for b in bins if b["count"] > 0]
        ys = [b["empirical_pos_rate"] for b in bins if b["count"] > 0]
        ax.plot(xs, ys, style, label=label, lw=1.8, markersize=5)
    ax.set_xlabel("Mean Predicted Probability")
    ax.set_ylabel("Empirical Phishing Fraction")
    ax.set_title("Stage 2 Calibration Reliability Curve (N = 47,048)")
    ax.legend(loc="upper left", fontsize=8.5)
    ax.grid(alpha=0.3)
    fig.savefig(FIG_DIR / "calibration_comparison.png", facecolor="white")
    plt.close(fig)

    # Precision-Recall Curve (zoomed near high precision/recall)
    fig, ax = plt.subplots(figsize=(6.0, 4.6))
    for label, p, ls in [
        ("Production LogReg", p_lr, "-"),
        ("XGBoost Page (As-Shipped XGB 3.0.5)", p_xr, "--"),
        ("XGBoost Page (Fixed base_score)", p_xf, "-."),
    ]:
        pr, rc, _ = precision_recall_curve(y_te, p)
        ax.plot(rc, pr, ls=ls, lw=2.0, label=label)
    ax.set_xlim(0.95, 1.001)
    ax.set_ylim(0.95, 1.001)
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Stage 2 Precision-Recall Curve (Zoomed Top-Right)")
    ax.legend(loc="lower left", fontsize=8.5)
    ax.grid(alpha=0.3)
    fig.savefig(FIG_DIR / "pr_zoomed_comparison.png", facecolor="white")
    plt.close(fig)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    pg_df = pd.read_csv(DATA_DIR / "phiusiil_pages.csv.gz")
    leak_audit = audit_dataset_and_leakage(pg_df)
    te_in_tr_mask = leak_audit.pop("te_unseen_mask")

    X_all = pg_df[PAGE_MODEL_FEATURES].to_numpy(dtype=np.float32)
    y_all = pg_df["label"].to_numpy(dtype=int)
    va_mask = (pg_df["split"] == "val").values
    te_mask = (pg_df["split"] == "test").values
    X_va, y_va = X_all[va_mask], y_all[va_mask]
    X_te, y_te = X_all[te_mask], y_all[te_mask]

    lr_m = PortableLogReg.from_json(PROD_LR_PATH)
    xgb_raw = load_xgb(CAND_XGB_PATH)
    xgb_fixed = load_xgb_stripped_base_score(CAND_XGB_PATH)

    p_lr_te = lr_m.predict_proba(X_te)[:, 1]
    p_xr_te = xgb_raw.predict_proba(X_te)[:, 1]
    p_xf_te = xgb_fixed.predict_proba(X_te)[:, 1]

    p_lr_va = lr_m.predict_proba(X_va)[:, 1]
    p_xr_va = xgb_raw.predict_proba(X_va)[:, 1]
    p_xf_va = xgb_fixed.predict_proba(X_va)[:, 1]

    res_lr_te = eval_metrics_bundle(y_te, p_lr_te)
    res_xr_te = eval_metrics_bundle(y_te, p_xr_te)
    res_xf_te = eval_metrics_bundle(y_te, p_xf_te)

    # Unseen-DOM-vector subset of Test
    unseen = ~te_in_tr_mask
    unseen_comp = {
        "n_unseen_dom_vector_rows": int(unseen.sum()),
        "n_seen_dom_vector_rows": int(te_in_tr_mask.sum()),
        "unseen_logreg": eval_metrics_bundle(y_te[unseen], p_lr_te[unseen]),
        "unseen_xgb_as_shipped": eval_metrics_bundle(y_te[unseen], p_xr_te[unseen]),
        "unseen_xgb_fixed_base": eval_metrics_bundle(y_te[unseen], p_xf_te[unseen]),
        "seen_logreg": eval_metrics_bundle(y_te[te_in_tr_mask], p_lr_te[te_in_tr_mask]),
        "seen_xgb_fixed_base": eval_metrics_bundle(y_te[te_in_tr_mask], p_xf_te[te_in_tr_mask]),
    }

    # Disagreement analysis (LR vs Fixed XGB and LR vs As-Shipped XGB)
    pl = (p_lr_te >= 0.5).astype(int)
    pxr = (p_xr_te >= 0.5).astype(int)
    pxf = (p_xf_te >= 0.5).astype(int)
    disagreements = {
        "fixed_xgb_vs_lr": {
            "fp_lr_only": int(((y_te == 0) & (pl == 1) & (pxf == 0)).sum()),
            "fp_xgb_only": int(((y_te == 0) & (pl == 0) & (pxf == 1)).sum()),
            "fn_lr_only": int(((y_te == 1) & (pl == 0) & (pxf == 1)).sum()),
            "fn_xgb_only": int(((y_te == 1) & (pl == 1) & (pxf == 0)).sum()),
        },
        "shipped_xgb_305_vs_lr": {
            "fp_lr_only": int(((y_te == 0) & (pl == 1) & (pxr == 0)).sum()),
            "fp_xgb_only": int(((y_te == 0) & (pl == 0) & (pxr == 1)).sum()),
            "fn_lr_only": int(((y_te == 1) & (pl == 0) & (pxr == 1)).sum()),
            "fn_xgb_only": int(((y_te == 1) & (pl == 1) & (pxr == 0)).sum()),
        },
    }

    # Hybrid two-stage impact with unchanged Stage-1 url_model.json (alpha=0.40, tau=0.03)
    df_urls = pd.read_csv(DATA_DIR / "urls.csv.gz")
    z = np.load(CACHE_PATH, allow_pickle=False)
    from phishora.features import DEPLOY_FEATURE_NAMES
    dep_idx = [list(z["names"]).index(f) for f in DEPLOY_FEATURE_NAMES]
    url_m = load_xgb(PROD_URL_PATH)
    te_url_mask = (df_urls["split"] == "test").values
    p_url_all_te = url_m.predict_proba(z["X"][te_url_mask][:, dep_idx])[:, 1]
    u2i = {u: i for i, u in enumerate(df_urls.loc[te_url_mask, "url"])}
    p_url_pg = p_url_all_te[[u2i[u] for u in pg_df.loc[te_mask, "url"]]]
    esc = p_url_pg >= 0.03
    hybrid = {}
    for label, pp in [("logreg", p_lr_te), ("xgb_as_shipped", p_xr_te), ("xgb_fixed_base", p_xf_te)]:
        fused = np.where(esc, 0.40 * p_url_pg + 0.60 * pp, p_url_pg)
        mh = compute_metrics(y_te, fused, threshold=0.50)
        hybrid[label] = {**mh.as_dict(), "brier": float(brier_score_loss(y_te, fused))}

    # TreeSHAP additivity under 3.0.5
    sh_raw = tree_shap_xgb(xgb_raw, X_te[:500])
    sh_fix = tree_shap_xgb(xgb_fixed, X_te[:500])
    err_raw = max(abs(float(p_xr_te[i]) - 1.0 / (1.0 + math.exp(-float(np.sum(sh_raw[i]))))) for i in range(500))
    err_fix = max(abs(float(p_xf_te[i]) - 1.0 / (1.0 + math.exp(-float(np.sum(sh_fix[i]))))) for i in range(500))

    make_plots(y_te, p_lr_te, p_xr_te, p_xf_te,
               res_lr_te["calibration_bins"], res_xr_te["calibration_bins"], res_xf_te["calibration_bins"])

    out = {
        "dataset_and_leakage": leak_audit,
        "features": audit_features(pg_df),
        "validation": {
            "logreg": eval_metrics_bundle(y_va, p_lr_va),
            "xgb_as_shipped": eval_metrics_bundle(y_va, p_xr_va),
            "xgb_fixed_base": eval_metrics_bundle(y_va, p_xf_va),
        },
        "test": {
            "logreg": res_lr_te,
            "xgb_as_shipped": res_xr_te,
            "xgb_fixed_base": res_xf_te,
        },
        "unseen_dom_vector_split": unseen_comp,
        "disagreements": disagreements,
        "hybrid_two_stage_impact": hybrid,
        "live_real_world_websites": evaluate_live_websites(lr_m, xgb_raw, xgb_fixed),
        "synthetic_and_spa_fixtures": evaluate_fixtures(lr_m, xgb_raw, xgb_fixed),
        "treeshap_additivity": {
            "bias_as_shipped_xgb305": float(sh_raw[0, -1]),
            "bias_fixed_base": float(sh_fix[0, -1]),
            "max_err_as_shipped": err_raw,
            "max_err_fixed": err_fix,
        },
        "performance": benchmark_performance(lr_m, CAND_XGB_PATH, X_te[:1000]),
    }
    (OUT_DIR / "evaluation_results.json").write_text(json.dumps(out, indent=2), encoding="utf-8")

    print(json.dumps({
        "test_lr": {k: res_lr_te[k] for k in ("accuracy", "precision", "recall", "f1", "fpr", "fnr", "fp", "fn", "brier", "ece")},
        "test_xgb_as_shipped": {k: res_xr_te[k] for k in ("accuracy", "precision", "recall", "f1", "fpr", "fnr", "fp", "fn", "brier", "ece")},
        "test_xgb_fixed_base": {k: res_xf_te[k] for k in ("accuracy", "precision", "recall", "f1", "fpr", "fnr", "fp", "fn", "brier", "ece")},
        "unseen_rows": unseen_comp["n_unseen_dom_vector_rows"],
        "unseen_lr_f1": round(unseen_comp["unseen_logreg"]["f1"], 4),
        "unseen_xgb_fixed_f1": round(unseen_comp["unseen_xgb_fixed_base"]["f1"], 4),
        "live": out["live_real_world_websites"]["groups"],
    }, indent=2))


if __name__ == "__main__":
    main()
