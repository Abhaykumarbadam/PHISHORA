"""Phase B: Comprehensive, read-only evaluation of Candidate 2B vs Production URL Model.

All outputs are written strictly inside experiments/phase_b_candidate_2b/.
No production models, pipelines, or canonical datasets are modified.
"""
from __future__ import annotations

import json
import math
import os
import sys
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

from phishora.explain import top_reasons, tree_shap_xgb  # noqa: E402
from phishora.features import (DEPLOY_FEATURE_NAMES, FEATURE_NAMES,  # noqa: E402
                               SUSPICIOUS_KEYWORDS, extract_batch,
                               extract_features)
from phishora.investigator import PAGE_MODEL_FEATURES  # noqa: E402
from phishora.models import compute_metrics  # noqa: E402
from phishora.portable import PortableLogReg, load_xgb  # noqa: E402
from phishora.url_utils import parse_url  # noqa: E402

OUT_DIR = Path(__file__).resolve().parent
FIG_DIR = OUT_DIR / "figures"
DATA_DIR = ROOT / "3 Dataset" / "processed"
PROD_MODEL_PATH = ROOT / "2 Source Code" / "phishora_ai" / "models" / "url_model.json"
PROD_META_PATH = ROOT / "2 Source Code" / "phishora_ai" / "models" / "url_model_meta.json"
PROD_PAGE_PATH = ROOT / "2 Source Code" / "phishora_ai" / "models" / "page_model.json"
CAND_MODEL_PATH = ROOT / "experiments" / "phase_2" / "final_models" / "url_model.json"
CAND_META_PATH = ROOT / "experiments" / "phase_2" / "final_models" / "url_model_meta.json"
CACHE_PATH = ROOT / "experiments" / "phase_2" / "url_features_cache.npz"


def expected_calibration_error(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        mask = (y_prob >= lo) & (y_prob < hi) if i < n_bins - 1 else (y_prob >= lo) & (y_prob <= hi)
        cnt = int(mask.sum())
        if cnt > 0:
            ece += (cnt / n) * abs(float(y_true[mask].mean()) - float(y_prob[mask].mean()))
    return float(ece)


def evade_url(url: str, mode: str) -> str:
    p = parse_url(url)
    host = p.host if p.host.startswith("www.") or p.is_ip else "www." + p.host
    if mode == "https_www":
        return f"https://{host}{p.path}" + (f"?{p.query}" if p.query else "")
    if mode == "root_only":
        return f"https://{host}/"
    if mode == "keyword_strip":
        path = p.path
        for k in sorted(SUSPICIOUS_KEYWORDS, key=len, reverse=True):
            path = path.replace(k, "").replace(k.capitalize(), "")
        return f"{p.scheme}://{p.host}{path or '/'}"
    raise ValueError(mode)


def audit_datasets(df: pd.DataFrame, ext_df: pd.DataFrame, page_df: pd.DataFrame) -> dict:
    splits = {}
    for sp in ("train", "val", "test"):
        sub = df[df["split"] == sp]
        splits[sp] = {
            "total": int(len(sub)),
            "benign": int((sub["label"] == 0).sum()),
            "phishing": int((sub["label"] == 1).sum()),
            "phishing_pct": round(float((sub["label"] == 1).mean() * 100), 2),
            "unique_urls": int(sub["url"].nunique()),
            "unique_domains": int(sub["reg_domain"].nunique()),
        }
    tr_d = set(df.loc[df["split"] == "train", "reg_domain"].dropna())
    va_d = set(df.loc[df["split"] == "val", "reg_domain"].dropna())
    te_d = set(df.loc[df["split"] == "test", "reg_domain"].dropna())
    ex_d = set(ext_df["reg_domain"].dropna())
    return {
        "main_total": int(len(df)),
        "main_unique_urls": int(df["url"].nunique()),
        "main_duplicate_urls": int(len(df) - df["url"].nunique()),
        "main_unique_domains": int(df["reg_domain"].nunique()),
        "splits": splits,
        "by_source": df.groupby(["source", "label"]).size().reset_index(name="count").to_dict("records"),
        "external_total": int(len(ext_df)),
        "external_unique_domains": int(ext_df["reg_domain"].nunique()),
        "page_total": int(len(page_df)),
        "domain_overlaps": {
            "train_val": len(tr_d & va_d),
            "train_test": len(tr_d & te_d),
            "val_test": len(va_d & te_d),
            "main_external": len((tr_d | va_d | te_d) & ex_d),
        },
        "url_overlaps": {
            "train_test": len(set(df.loc[df["split"] == "train", "url"]) & set(df.loc[df["split"] == "test", "url"])),
            "main_external": len(set(df["url"]) & set(ext_df["url"])),
        },
    }


def audit_features(df: pd.DataFrame, X_all: np.ndarray, cache_names: list[str]) -> dict:
    prod_meta = json.loads(PROD_META_PATH.read_text(encoding="utf-8"))
    cand_meta = json.loads(CAND_META_PATH.read_text(encoding="utf-8"))
    prod_json = json.loads(PROD_MODEL_PATH.read_text(encoding="utf-8"))
    cand_json = json.loads(CAND_MODEL_PATH.read_text(encoding="utf-8"))

    # Verify live extract_features() matches cached feature matrix on 200 sampled URLs
    sample_idx = np.linspace(0, len(df) - 1, 200, dtype=int)
    max_cache_diff = 0.0
    for idx in sample_idx:
        live_f = extract_features(df.iloc[idx]["url"])
        live_vec = np.array([live_f[n] for n in cache_names], dtype=np.float32)
        diff = float(np.max(np.abs(live_vec - X_all[idx])))
        max_cache_diff = max(max_cache_diff, diff)

    return {
        "deploy_feature_count": len(DEPLOY_FEATURE_NAMES),
        "prod_meta_matches_exact_order": prod_meta["features"] == DEPLOY_FEATURE_NAMES,
        "cand_meta_matches_exact_order": cand_meta["features"] == DEPLOY_FEATURE_NAMES,
        "prod_num_feature_booster": int(prod_json["learner"]["learner_model_param"]["num_feature"]),
        "cand_num_feature_booster": int(cand_json["learner"]["learner_model_param"]["num_feature"]),
        "prod_base_score_raw": prod_json["learner"]["learner_model_param"]["base_score"],
        "cand_base_score_raw": cand_json["learner"]["learner_model_param"]["base_score"],
        "cache_vs_live_max_abs_diff_200_urls": max_cache_diff,
        "excluded_shortcut_features": [f for f in FEATURE_NAMES if f not in DEPLOY_FEATURE_NAMES],
    }


def benchmark_model_performance(path: Path, X_te_sample: np.ndarray) -> dict:
    proc = psutil.Process(os.getpid())
    load_times = []
    rss_before = proc.memory_info().rss
    for _ in range(5):
        t0 = time.perf_counter()
        m = load_xgb(path)
        load_times.append((time.perf_counter() - t0) * 1000)
    rss_after = proc.memory_info().rss

    # Warm-up
    t0 = time.perf_counter()
    _ = m.predict_proba(X_te_sample[:1])
    warmup_ms = (time.perf_counter() - t0) * 1000

    # Single-URL inference (1,000 samples)
    inf_times = []
    for i in range(1000):
        t0 = time.perf_counter()
        _ = m.predict_proba(X_te_sample[i:i + 1])
        inf_times.append((time.perf_counter() - t0) * 1000)

    # Single-URL inference + TreeSHAP (500 samples)
    shap_times = []
    for i in range(500):
        t0 = time.perf_counter()
        _ = m.predict_proba(X_te_sample[i:i + 1])
        _ = tree_shap_xgb(m, X_te_sample[i:i + 1])
        shap_times.append((time.perf_counter() - t0) * 1000)

    raw_json = json.loads(path.read_text(encoding="utf-8"))
    trees = raw_json["learner"]["gradient_booster"]["model"]["trees"]
    total_nodes = sum(len(t["left_children"]) for t in trees)

    return {
        "file_size_bytes": int(path.stat().st_size),
        "file_size_mb": round(path.stat().st_size / (1024 * 1024), 3),
        "num_trees": len(trees),
        "total_nodes": int(total_nodes),
        "load_ms_median": round(float(np.median(load_times)), 2),
        "warmup_ms": round(warmup_ms, 3),
        "rss_delta_mb_approx": round((rss_after - rss_before) / (1024 * 1024), 2),
        "single_inf_mean_ms": round(float(np.mean(inf_times)), 4),
        "single_inf_median_ms": round(float(np.median(inf_times)), 4),
        "single_inf_p95_ms": round(float(np.percentile(inf_times, 95)), 4),
        "single_inf_plus_shap_mean_ms": round(float(np.mean(shap_times)), 4),
        "single_inf_plus_shap_median_ms": round(float(np.median(shap_times)), 4),
        "single_inf_plus_shap_p95_ms": round(float(np.percentile(shap_times, 95)), 4),
    }


def evaluate_explainability(prod_m, cand_m, X_te: np.ndarray) -> dict:
    sub_X = X_te[:1000]
    p_cand = cand_m.predict_proba(sub_X)[:, 1]
    sh_cand = tree_shap_xgb(cand_m, sub_X)
    sh_prod = tree_shap_xgb(prod_m, sub_X)

    # Additivity: sigmoid(sum(contribs + bias)) == predict_proba
    max_additivity_err = 0.0
    for i in range(len(sub_X)):
        margin = float(np.sum(sh_cand[i]))
        p_rec = 1.0 / (1.0 + math.exp(-margin))
        max_additivity_err = max(max_additivity_err, abs(float(p_cand[i]) - p_rec))

    # Feature attribution alignment between Production and Candidate 2B
    rhos, top3_overlaps, top1_agreements = [], [], []
    for i in range(len(sub_X)):
        c1, c2 = sh_prod[i, :-1], sh_cand[i, :-1]
        rho, _ = spearmanr(np.abs(c1), np.abs(c2))
        if not np.isnan(rho):
            rhos.append(float(rho))
        t1 = set(np.argsort(-np.abs(c1))[:3])
        t2 = set(np.argsort(-np.abs(c2))[:3])
        top3_overlaps.append(len(t1 & t2))
        top1_agreements.append(int(np.argmax(np.abs(c1)) == np.argmax(np.abs(c2))))

    sample_urls = [
        ("legitimate", "https://www.wikipedia.org/wiki/Phishing"),
        ("suspicious_shortener", "https://bit.ly/3xYzAbc"),
        ("phishing_brand", "http://paypal.com.account-verify.secure-login.tk/webscr/login.php?cmd=_login"),
    ]
    sample_explanations = []
    for label, url in sample_urls:
        feats = extract_features(url)
        x = np.array([[feats[f] for f in DEPLOY_FEATURE_NAMES]], dtype=np.float32)
        pp = float(prod_m.predict_proba(x)[0, 1])
        cp = float(cand_m.predict_proba(x)[0, 1])
        pr = top_reasons(DEPLOY_FEATURE_NAMES, x[0], tree_shap_xgb(prod_m, x)[0, :-1], k=5)
        cr = top_reasons(DEPLOY_FEATURE_NAMES, x[0], tree_shap_xgb(cand_m, x)[0, :-1], k=5)
        sample_explanations.append({
            "case": label, "url": url,
            "prod_p_url": round(pp, 4), "cand_p_url": round(cp, 4),
            "prod_top_reasons": [{"feature": r["feature"], "contrib": round(r["contribution"], 3), "text": r["text"]} for r in pr],
            "cand_top_reasons": [{"feature": r["feature"], "contrib": round(r["contribution"], 3), "text": r["text"]} for r in cr],
        })

    return {
        "n_samples_verified": len(sub_X),
        "cand_treeshap_max_prob_additivity_error": float(max_additivity_err),
        "mean_spearman_abs_shap_vs_prod": round(float(np.mean(rhos)), 4),
        "top1_feature_agreement_pct": round(float(np.mean(top1_agreements) * 100), 2),
        "mean_top3_feature_overlap_out_of_3": round(float(np.mean(top3_overlaps)), 3),
        "sample_explanations": sample_explanations,
    }


def make_plots(y_te: np.ndarray, p_prod: np.ndarray, p_cand: np.ndarray, m_prod, m_cand) -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({"font.size": 10, "savefig.dpi": 180, "savefig.bbox": "tight"})

    # ROC Curve
    fpr_p, tpr_p, _ = roc_curve(y_te, p_prod)
    fpr_c, tpr_c, _ = roc_curve(y_te, p_cand)
    fig, ax = plt.subplots(figsize=(6.0, 4.6))
    ax.plot(fpr_p, tpr_p, label=f"Production (300 trees, d=6) AUC={m_prod.roc_auc:.4f}", lw=2.0)
    ax.plot(fpr_c, tpr_c, label=f"Candidate 2B (450 trees, d=8) AUC={m_cand.roc_auc:.4f}", lw=2.0, ls="--")
    ax.plot([0, 1], [0, 1], "k:", alpha=0.5)
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("Stage 1 ROC Curve — Canonical Test Split (N = 61,106)")
    ax.legend(loc="lower right")
    ax.grid(alpha=0.3)
    fig.savefig(FIG_DIR / "roc_comparison.png", facecolor="white")
    plt.close(fig)

    # Precision-Recall Curve
    prec_p, rec_p, _ = precision_recall_curve(y_te, p_prod)
    prec_c, rec_c, _ = precision_recall_curve(y_te, p_cand)
    fig, ax = plt.subplots(figsize=(6.0, 4.6))
    ax.plot(rec_p, prec_p, label=f"Production (300 trees, d=6) PR-AUC={m_prod.pr_auc:.4f}", lw=2.0)
    ax.plot(rec_c, prec_c, label=f"Candidate 2B (450 trees, d=8) PR-AUC={m_cand.pr_auc:.4f}", lw=2.0, ls="--")
    ax.set_xlabel("Recall")
    ax.set_ylabel("Precision")
    ax.set_title("Stage 1 Precision-Recall Curve — Canonical Test Split (N = 61,106)")
    ax.legend(loc="lower left")
    ax.grid(alpha=0.3)
    fig.savefig(FIG_DIR / "pr_comparison.png", facecolor="white")
    plt.close(fig)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    df = pd.read_csv(DATA_DIR / "urls.csv.gz")
    ext_df = pd.read_csv(DATA_DIR / "external_phishdb.csv.gz")
    page_df = pd.read_csv(DATA_DIR / "phiusiil_pages.csv.gz")

    z = np.load(CACHE_PATH, allow_pickle=False)
    cache_names = list(z["names"])
    dep_idx = [cache_names.index(f) for f in DEPLOY_FEATURE_NAMES]
    X_all = z["X"]
    X_dep = X_all[:, dep_idx]
    Xe_dep = z["Xe"][:, dep_idx]

    va_mask = (df["split"] == "val").values
    te_mask = (df["split"] == "test").values
    X_va, y_va = X_dep[va_mask], df["label"].values[va_mask]
    X_te, y_te = X_dep[te_mask], df["label"].values[te_mask]
    X_ext = Xe_dep

    prod_m = load_xgb(PROD_MODEL_PATH)
    cand_m = load_xgb(CAND_MODEL_PATH)

    # Batch inference
    t0 = time.perf_counter()
    p_prod_te = prod_m.predict_proba(X_te)[:, 1]
    prod_batch_ms = (time.perf_counter() - t0) / len(X_te) * 1000
    t0 = time.perf_counter()
    p_cand_te = cand_m.predict_proba(X_te)[:, 1]
    cand_batch_ms = (time.perf_counter() - t0) / len(X_te) * 1000

    p_prod_va = prod_m.predict_proba(X_va)[:, 1]
    p_cand_va = cand_m.predict_proba(X_va)[:, 1]
    p_prod_ext = prod_m.predict_proba(X_ext)[:, 1]
    p_cand_ext = cand_m.predict_proba(X_ext)[:, 1]

    m_prod_te = compute_metrics(y_te, p_prod_te, threshold=0.5)
    m_cand_te = compute_metrics(y_te, p_cand_te, threshold=0.5)
    m_prod_va = compute_metrics(y_va, p_prod_va, threshold=0.5)
    m_cand_va = compute_metrics(y_va, p_cand_va, threshold=0.5)

    # Threshold sweep on Test
    thresh_rows = []
    for th in (0.03, 0.05, 0.15, 0.35, 0.50, 0.65):
        mp = compute_metrics(y_te, p_prod_te, threshold=th)
        mc = compute_metrics(y_te, p_cand_te, threshold=th)
        thresh_rows.append({
            "threshold": th,
            "prod_f1": round(mp.f1, 4), "cand_f1": round(mc.f1, 4),
            "prod_recall": round(mp.recall, 4), "cand_recall": round(mc.recall, 4),
            "prod_fpr": round(mp.fpr, 4), "cand_fpr": round(mc.fpr, 4),
            "prod_fp": mp.fp, "cand_fp": mc.fp,
            "prod_ext_recall": round(float((p_prod_ext >= th).mean()), 4),
            "cand_ext_recall": round(float((p_cand_ext >= th).mean()), 4),
        })

    # Per-source breakdown on Test
    te_df = df[te_mask].reset_index(drop=True)
    source_rows = []
    for src in sorted(te_df["source"].unique()):
        msk = (te_df["source"] == src).values
        ys = y_te[msk]
        mp = compute_metrics(ys, p_prod_te[msk], threshold=0.5)
        mc = compute_metrics(ys, p_cand_te[msk], threshold=0.5)
        source_rows.append({
            "source": src, "n": int(msk.sum()), "phish_count": int((ys == 1).sum()),
            "prod_acc": round(mp.accuracy, 4), "cand_acc": round(mc.accuracy, 4),
            "prod_fp": mp.fp, "cand_fp": mc.fp,
            "prod_fn": mp.fn, "cand_fn": mc.fn,
        })

    # Disagreement / Error analysis
    pred_p = (p_prod_te >= 0.5).astype(int)
    pred_c = (p_cand_te >= 0.5).astype(int)
    disagree_fp_cand_only = int(((y_te == 0) & (pred_p == 0) & (pred_c == 1)).sum())
    disagree_fp_prod_only = int(((y_te == 0) & (pred_p == 1) & (pred_c == 0)).sum())
    disagree_fn_cand_only = int(((y_te == 1) & (pred_p == 1) & (pred_c == 0)).sum())
    disagree_fn_prod_only = int(((y_te == 1) & (pred_p == 0) & (pred_c == 1)).sum())

    # Hybrid pipeline impact (using unchanged Stage-2 PortableLogReg + alpha=0.40, tau=0.03)
    page_model = PortableLogReg.from_json(PROD_PAGE_PATH)
    pg_te = page_df[page_df["split"] == "test"].reset_index(drop=True)
    p_page_te = page_model.predict_proba(pg_te[PAGE_MODEL_FEATURES].values.astype(float))[:, 1]
    url_to_te = {u: i for i, u in enumerate(te_df["url"])}
    pg_idx = [url_to_te[u] for u in pg_te["url"]]
    y_pg = pg_te["label"].values
    hybrid_comp = {}
    for name, pu in (("production", p_prod_te[pg_idx]), ("candidate_2b", p_cand_te[pg_idx])):
        for tau in (0.03, 0.05):
            esc = pu >= tau
            fused = np.where(esc, 0.40 * pu + 0.60 * p_page_te, pu)
            mh = compute_metrics(y_pg, fused, threshold=0.50)
            hybrid_comp[f"{name}_tau_{tau}"] = {
                "escalation_rate": round(float(esc.mean()), 4),
                "early_gating_misses": int(((y_pg == 1) & (~esc)).sum()),
                "f1": round(mh.f1, 4), "precision": round(mh.precision, 4),
                "recall": round(mh.recall, 4), "fpr": round(mh.fpr, 4),
                "fp": mh.fp, "fn": mh.fn,
            }

    # URL evasion check (5,000 test phishing URLs)
    ph_sample = te_df[te_df["label"] == 1].sample(n=5000, random_state=7)
    evasion_rows = []
    for mode in ("original", "https_www", "root_only", "keyword_strip"):
        urls = ph_sample["url"].tolist() if mode == "original" else [evade_url(u, mode) for u in ph_sample["url"]]
        F, _ = extract_batch(urls)
        Xf = F[DEPLOY_FEATURE_NAMES].values.astype(np.float32)
        pp = prod_m.predict_proba(Xf)[:, 1]
        pc = cand_m.predict_proba(Xf)[:, 1]
        evasion_rows.append({
            "mode": mode,
            "prod_recall_05": round(float((pp >= 0.5).mean()), 4),
            "cand_recall_05": round(float((pc >= 0.5).mean()), 4),
            "prod_gate_003": round(float((pp >= 0.03).mean()), 4),
            "cand_gate_003": round(float((pc >= 0.03).mean()), 4),
        })

    make_plots(y_te, p_prod_te, p_cand_te, m_prod_te, m_cand_te)

    summary = {
        "datasets": audit_datasets(df, ext_df, page_df),
        "features": audit_features(df, X_all, cache_names),
        "validation": {
            "production": m_prod_va.as_dict(),
            "candidate_2b": m_cand_va.as_dict(),
        },
        "test": {
            "production": {**m_prod_te.as_dict(), "brier": float(brier_score_loss(y_te, p_prod_te)),
                           "ece": expected_calibration_error(y_te, p_prod_te), "batch_ms_per_url": round(prod_batch_ms, 5)},
            "candidate_2b": {**m_cand_te.as_dict(), "brier": float(brier_score_loss(y_te, p_cand_te)),
                             "ece": expected_calibration_error(y_te, p_cand_te), "batch_ms_per_url": round(cand_batch_ms, 5)},
        },
        "classification_reports": {
            "production": classification_report(y_te, pred_p, target_names=["Benign", "Phishing"], digits=4),
            "candidate_2b": classification_report(y_te, pred_c, target_names=["Benign", "Phishing"], digits=4),
        },
        "external_2026": {
            "n": len(X_ext),
            "prod_recall_05": float((p_prod_ext >= 0.5).mean()),
            "cand_recall_05": float((p_cand_ext >= 0.5).mean()),
            "prod_gate_003": float((p_prod_ext >= 0.03).mean()),
            "cand_gate_003": float((p_cand_ext >= 0.03).mean()),
            "prod_gate_005": float((p_prod_ext >= 0.05).mean()),
            "cand_gate_005": float((p_cand_ext >= 0.05).mean()),
        },
        "threshold_sweep": thresh_rows,
        "per_source_test": source_rows,
        "disagreements": {
            "fp_cand_only": disagree_fp_cand_only, "fp_prod_only": disagree_fp_prod_only,
            "fn_cand_only": disagree_fn_cand_only, "fn_prod_only": disagree_fn_prod_only,
        },
        "hybrid_impact": hybrid_comp,
        "evasion_5000": evasion_rows,
        "explainability": evaluate_explainability(prod_m, cand_m, X_te),
        "performance": {
            "production": benchmark_model_performance(PROD_MODEL_PATH, X_te[:1000]),
            "candidate_2b": benchmark_model_performance(CAND_MODEL_PATH, X_te[:1000]),
        },
    }

    (OUT_DIR / "evaluation_results.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    pd.DataFrame(thresh_rows).to_csv(OUT_DIR / "threshold_sweep.csv", index=False)
    pd.DataFrame(source_rows).to_csv(OUT_DIR / "per_source_test.csv", index=False)
    pd.DataFrame(evasion_rows).to_csv(OUT_DIR / "evasion_comparison.csv", index=False)
    print(json.dumps({
        "test_prod_f1": round(m_prod_te.f1, 4), "test_cand_f1": round(m_cand_te.f1, 4),
        "test_prod_fpr": round(m_prod_te.fpr, 4), "test_cand_fpr": round(m_cand_te.fpr, 4),
        "test_prod_auc": round(m_prod_te.roc_auc, 4), "test_cand_auc": round(m_cand_te.roc_auc, 4),
        "ext_prod": summary["external_2026"]["prod_recall_05"], "ext_cand": summary["external_2026"]["cand_recall_05"],
        "perf_prod": summary["performance"]["production"], "perf_cand": summary["performance"]["candidate_2b"],
        "additivity_err": summary["explainability"]["cand_treeshap_max_prob_additivity_error"],
    }, indent=2))


if __name__ == "__main__":
    main()
