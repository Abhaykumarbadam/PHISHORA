"""Evaluate the complete two-stage Phishora AI pipeline.

1. Tune the fusion weight alpha and the escalation threshold tau on the
   validation split and write models/risk_config.json.
2. Compare URL-only, page-only, always-fused and two-stage variants on the
   PhiUSIIL test split (the rows for which page evidence exists).
3. URL-evasion experiment: phishing URLs are rewritten to look benign and the
   detection rate of each variant is measured.
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd

from common import cols, load_url_features, write_json, RESULTS_DIR
from phishora.config import MODEL_DIR, PROCESSED_DIR, SAFE_UPPER, PHISHING_LOWER
from phishora.features import extract_batch

from phishora.models import compute_metrics, load
from phishora.features import SUSPICIOUS_KEYWORDS
from phishora.url_utils import parse_url


def fused_scores(p_url, p_page, alpha, tau):
    esc = p_url >= tau
    s = np.where(esc, alpha * p_url + (1 - alpha) * p_page, p_url) * 100
    return s, esc


def verdicts(scores):
    return np.where(scores >= PHISHING_LOWER, "Phishing", np.where(scores >= SAFE_UPPER, "Suspicious", "Safe"))


def evade(url: str, mode: str) -> str:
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


def main():
    df, X, Xe, ext = load_url_features()
    url_art = load(MODEL_DIR / "url_model.joblib")
    full_art = load(MODEL_DIR / "url_model_full.joblib")
    page_art = load(MODEL_DIR / "page_model.joblib")
    um, uf = url_art["model"], url_art["features"]

    pg = pd.read_csv(PROCESSED_DIR / "phiusiil_pages.csv.gz")
    idx = pd.Series(np.arange(len(df)), index=df["url"])
    rows = idx.loc[pg["url"]].values
    pg["p_url"] = um.predict_proba(X[rows][:, cols(uf)])[:, 1]
    pg["p_url_full"] = full_art["model"].predict_proba(X[rows][:, cols(full_art["features"])])[:, 1]
    pg["p_page"] = page_art["model"].predict_proba(pg[page_art["features"]].values.astype(float))[:, 1]
    va, te = pg[pg.split == "val"], pg[pg.split == "test"]

    # ---------------- 1. tuning on validation ------------------------------------
    alpha_curve = []
    for a in np.round(np.arange(0, 1.0001, 0.05), 2):
        s, _ = fused_scores(va.p_url.values, va.p_page.values, a, 0.0)
        m = compute_metrics(va.label.values, s / 100)
        alpha_curve.append({"alpha": float(a), "f1": m.f1, "recall": m.recall, "fpr": m.fpr})
    best_f1 = max(r["f1"] for r in alpha_curve)
    # stability rule: the alphas whose F1 is within 0.1 percentage point of the best form a
    # plateau; take its midpoint (snapped to the 0.05 grid).  Differences inside the plateau
    # are noise, and the midpoint keeps both sources of evidence in the decision while staying
    # as far as possible from the edges where one source starts to override the other.
    near = [r["alpha"] for r in alpha_curve if r["f1"] >= best_f1 - 0.001]
    alpha = float(np.round(np.floor(((min(near) + max(near)) / 2) / 0.05 + 1e-9) * 0.05, 2))

    tau_curve = []
    for t in [0.0, 0.005, 0.01, 0.02, 0.03, 0.05, 0.075, 0.1, 0.15, 0.2, 0.25, 0.3, 0.4, 0.5]:
        s, esc = fused_scores(va.p_url.values, va.p_page.values, alpha, t)
        m = compute_metrics(va.label.values, s / 100)
        tau_curve.append({"tau": t, "escalation_rate": float(esc.mean()),
                          "escalation_legit": float(esc[va.label.values == 0].mean()),
                          "escalation_phish": float(esc[va.label.values == 1].mean()),
                          "f1": m.f1, "recall": m.recall, "fpr": m.fpr})
    f1_all = tau_curve[0]["f1"]
    rec_all = tau_curve[0]["recall"]
    # largest tau that loses at most 0.1 percentage point of recall and F1 versus scanning everything
    tau = max(r["tau"] for r in tau_curve if r["recall"] >= rec_all - 0.001 and r["f1"] >= f1_all - 0.001)
    with open(MODEL_DIR / "risk_config.json", "w") as fh:
        json.dump({"URL_WEIGHT": alpha, "ESCALATION_THRESHOLD": tau}, fh, indent=2)
    print(f"tuned alpha={alpha} tau={tau}")

    # ---------------- 2. test comparison ------------------------------------------
    yt = te.label.values
    variants = {
        "Stage 1 only (URL model)": (te.p_url.values * 100, np.zeros(len(te), bool)),
        "Page evidence only": (te.p_page.values * 100, np.ones(len(te), bool)),
        "Fusion, always investigate": fused_scores(te.p_url.values, te.p_page.values, alpha, 0.0),
        "Phishora AI two-stage": fused_scores(te.p_url.values, te.p_page.values, alpha, tau),
    }
    comp = []
    for name, (s, esc) in variants.items():
        m = compute_metrics(yt, s / 100).as_dict()
        v = verdicts(s)
        comp.append({"variant": name, **m, "escalation_rate": float(esc.mean()),
                     "legit_safe": float((v[yt == 0] == "Safe").mean()),
                     "legit_suspicious": float((v[yt == 0] == "Suspicious").mean()),
                     "legit_phishing": float((v[yt == 0] == "Phishing").mean()),
                     "phish_safe": float((v[yt == 1] == "Safe").mean()),
                     "phish_suspicious": float((v[yt == 1] == "Suspicious").mean()),
                     "phish_phishing": float((v[yt == 1] == "Phishing").mean())})
    pd.DataFrame(comp).to_csv(RESULTS_DIR / "pipeline_comparison.csv", index=False)
    s2, esc2 = variants["Phishora AI two-stage"]
    np.save(RESULTS_DIR / "pipeline_test_scores.npy", s2.astype(np.float32))
    np.save(RESULTS_DIR / "pipeline_test_labels.npy", yt.astype(np.int8))

    # operating points on the test split for three escalation thresholds
    ops = []
    for t in sorted({tau, 0.10, 0.15}):
        s_, e_ = fused_scores(te.p_url.values, te.p_page.values, alpha, t)
        m = compute_metrics(yt, s_ / 100)
        ops.append({"tau": t, "escalation_rate": float(e_.mean()), "escalation_legit": float(e_[yt == 0].mean()),
                    "escalation_phish": float(e_[yt == 1].mean()), "recall": m.recall, "precision": m.precision,
                    "f1": m.f1, "fpr": m.fpr})
    pd.DataFrame(ops).to_csv(RESULTS_DIR / "operating_points.csv", index=False)

    # escalation rate of the Stage-1 gate on the full mixed test split, by source
    te_all = (df["split"] == "test").values
    p_all = um.predict_proba(X[te_all][:, cols(uf)])[:, 1]
    esc_src = (pd.DataFrame({"source": df.loc[te_all, "source"].values, "label": df.loc[te_all, "label"].values,
                             "escalated": p_all >= tau})
               .groupby(["source", "label"])["escalated"].agg(["mean", "size"]).reset_index())
    esc_src.to_csv(RESULTS_DIR / "escalation_by_source.csv", index=False)

    # ---------------- 3. URL evasion ------------------------------------------------
    ph = te[te.label == 1].sample(n=min(5000, int((te.label == 1).sum())), random_state=7)
    ev = []
    for mode in ("original", "https_www", "root_only", "keyword_strip"):
        urls = ph["url"].tolist() if mode == "original" else [evade(u, mode) for u in ph["url"]]
        F, ok = extract_batch(urls)
        Xf = F.values.astype(np.float32)
        pu_full = full_art["model"].predict_proba(Xf[:, cols(full_art["features"])])[:, 1]
        pu = um.predict_proba(Xf[:, cols(uf)])[:, 1]
        pp = ph["p_page"].values
        s_two, esc = fused_scores(pu, pp, alpha, tau)
        s_all, _ = fused_scores(pu, pp, alpha, 0.0)
        ev.append({"transformation": mode,
                   "url_model_full_features": float((pu_full >= 0.5).mean()),
                   "url_model_deployed": float((pu >= 0.5).mean()),
                   "two_stage": float((s_two >= 50).mean()),
                   "fusion_always": float((s_all >= 50).mean()),
                   "escalation_rate": float(esc.mean())})
        print(ev[-1])
    pd.DataFrame(ev).to_csv(RESULTS_DIR / "evasion_results.csv", index=False)

    write_json({"alpha": alpha, "tau": tau, "alpha_curve": alpha_curve, "tau_curve": tau_curve, "operating_points": ops,
                "escalation_by_source": esc_src.to_dict("records"),
                "comparison": comp, "evasion": ev, "n_test": int(len(te)), "n_val": int(len(va))},
               "pipeline_results.json")
    print(pd.DataFrame(comp)[["variant", "accuracy", "precision", "recall", "f1", "fpr", "fnr", "escalation_rate"]].to_string())


if __name__ == "__main__":
    main()
