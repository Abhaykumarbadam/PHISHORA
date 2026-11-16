"""Generate every result figure used in Chapter 7 (PNG, 200 dpi, print-safe)."""
from __future__ import annotations

import json

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.metrics import roc_curve, confusion_matrix  # noqa: E402

from common import cols, load_url_features, RESULTS_DIR  # noqa: E402
from phishora.config import FIG_DIR, MODEL_DIR, PROCESSED_DIR  # noqa: E402
from phishora.explain import tree_shap_xgb  # noqa: E402
from phishora.models import MODEL_LABELS, load  # noqa: E402

S1, S2, S3, S4, S5 = "#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#6250d6"
SAFE, WARN, BAD = "#17795a", "#c98500", "#b3261e"
INK, MUTED, GRID = "#1b2a41", "#52514e", "#e3e6ea"

plt.rcParams.update({
    "font.family": "DejaVu Sans", "font.size": 9.5, "axes.edgecolor": MUTED, "axes.labelcolor": INK,
    "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
    "axes.grid": True, "grid.color": GRID, "grid.linewidth": 0.6, "axes.axisbelow": True,
    "legend.frameon": False, "savefig.dpi": 200, "savefig.bbox": "tight", "axes.titlesize": 10.5,
    "axes.titleweight": "bold", "axes.titlecolor": INK,
})


def save(fig, name):
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIG_DIR / name, facecolor="white")
    plt.close(fig)
    print("saved", name)


def fig_dataset():
    s = json.load(open(PROCESSED_DIR / "data_summary.json"))
    rows = pd.DataFrame(s["final_by_source_label"])
    rows["cls"] = rows["label"].map({0: "Legitimate", 1: "Phishing"})
    fig, ax = plt.subplots(figsize=(6.4, 2.6))
    labels = [f"{r.source}\n({r.cls})" for r in rows.itertuples()]
    colors = [S1 if c == 0 else S2 for c in rows["label"]]
    ax.barh(labels, rows["n"], color=colors, height=0.55)
    for i, v in enumerate(rows["n"]):
        ax.text(v + 1500, i, f"{v:,}", va="center", color=INK, fontsize=9)
    ax.set_xlabel("Unique URLs after cleaning")
    ax.set_xlim(0, rows["n"].max() * 1.18)
    ax.grid(axis="y", visible=False)
    ax.invert_yaxis()
    save(fig, "fig_dataset_composition.png")


def fig_stage1(res):
    order = ["logreg", "dtree", "rf", "svm", "xgb"]
    fig, axes = plt.subplots(1, 2, figsize=(7.2, 2.9), sharey=True)
    for ax, metric, title in ((axes[0], "f1", "F1-score (test)"), (axes[1], "recall", "Recall (test)")):
        x = np.arange(len(order))
        for k, (fs, col, hatch) in enumerate((("FULL", S1, ""), ("DEPLOY", S2, "///"))):
            vals = [res[(res.feature_set == fs) & (res.model == m)][metric].iloc[0] for m in order]
            ax.bar(x + (k - 0.5) * 0.36, vals, width=0.34, color=col, hatch=hatch, edgecolor="white", linewidth=0.5,
                   label="All 42 features" if fs == "FULL" else "Deployed 40 features (no HTTPS / www)")
            for xi, v in zip(x, vals):
                ax.text(xi + (k - 0.5) * 0.36, v + 0.004, f"{v:.3f}", ha="center", fontsize=6.6, color=INK, rotation=90)
        ax.set_xticks(x, ["LR", "DT", "RF", "SVM", "XGB"])
        ax.set_ylim(0.70, 1.03)
        ax.set_title(title)
    axes[0].legend(loc="upper left", bbox_to_anchor=(0, -0.13), ncol=2, fontsize=8.5)
    save(fig, "fig_stage1_comparison.png")


def fig_roc(df):
    te = (df["split"] == "test").values
    y = df.loc[te, "label"].values
    fig, ax = plt.subplots(figsize=(4.4, 3.8))
    for m, c in zip(["logreg", "dtree", "rf", "svm", "xgb"], [S1, S2, S3, S4, S5]):
        p = np.load(RESULTS_DIR / f"proba_test_DEPLOY_{m}.npy")
        fpr, tpr, _ = roc_curve(y, p)
        from sklearn.metrics import auc
        ax.plot(fpr, tpr, color=c, lw=1.8, label=f"{MODEL_LABELS[m]} (AUC {auc(fpr, tpr):.3f})")
    ax.plot([0, 1], [0, 1], color=MUTED, lw=0.8, ls="--")
    ax.set_xlabel("False-positive rate")
    ax.set_ylabel("True-positive rate (recall)")
    ax.set_title("ROC curves, deployed feature set")
    ax.legend(loc="lower right", fontsize=7.8)
    save(fig, "fig_roc_deploy.png")


def plot_cm(cm, title, name, labels=("Legitimate", "Phishing")):
    fig, ax = plt.subplots(figsize=(3.6, 3.1))
    ax.grid(False)
    norm = cm / cm.sum(axis=1, keepdims=True)
    ax.imshow(norm, cmap="Blues", vmin=0, vmax=1)
    for i in range(2):
        for j in range(2):
            ax.text(j, i, f"{cm[i, j]:,}\n({norm[i, j] * 100:.1f}%)", ha="center", va="center",
                    color="white" if norm[i, j] > 0.6 else INK, fontsize=9.5)
    ax.set_xticks([0, 1], labels)
    ax.set_yticks([0, 1], labels)
    ax.set_xlabel("Predicted")
    ax.set_ylabel("Actual")
    ax.set_title(title)
    for s in ax.spines.values():
        s.set_visible(False)
    save(fig, name)


def fig_shap(df, X):
    art = load(MODEL_DIR / "url_model.joblib")
    if art["name"] != "xgb":
        return
    te = np.where((df["split"] == "test").values)[0]
    rng = np.random.default_rng(0)
    idx = rng.choice(te, size=3000, replace=False)
    Xs = X[idx][:, cols(art["features"])]
    sv = tree_shap_xgb(art["model"], Xs)[:, :-1]
    names = np.array(art["features"])
    imp = np.abs(sv).mean(axis=0)
    order = np.argsort(-imp)[:15]
    pd.DataFrame({"feature": names[np.argsort(-imp)], "mean_abs_shap": imp[np.argsort(-imp)]}).to_csv(
        RESULTS_DIR / "shap_importance.csv", index=False)

    fig, ax = plt.subplots(figsize=(5.6, 4.2))
    ax.barh(names[order][::-1], imp[order][::-1], color=S1, height=0.6)
    ax.set_xlabel("Mean |SHAP value| (log-odds)")
    ax.set_title("Global feature importance (TreeSHAP)")
    ax.grid(axis="y", visible=False)
    save(fig, "fig_shap_importance.png")

    fig, ax = plt.subplots(figsize=(6.2, 4.6))
    for r, j in enumerate(order[::-1]):
        v = Xs[:, j]
        lo, hi = np.percentile(v, 2), np.percentile(v, 98)
        c = np.clip((v - lo) / (hi - lo + 1e-9), 0, 1)
        jitter = rng.normal(0, 0.12, size=len(v))
        sc = ax.scatter(sv[:, j], r + jitter, c=c, cmap="coolwarm", s=4, alpha=0.6, linewidths=0)
    ax.set_yticks(range(len(order)), names[order][::-1])
    ax.axvline(0, color=MUTED, lw=0.8)
    ax.set_xlabel("SHAP value (impact on log-odds of phishing)")
    ax.set_title("TreeSHAP summary, 3,000 test URLs")
    cb = fig.colorbar(sc, ax=ax, pad=0.01)
    cb.set_label("Feature value (low to high)")
    cb.set_ticks([0, 1], labels=["low", "high"])
    ax.grid(axis="y", visible=False)
    save(fig, "fig_shap_beeswarm.png")


def fig_page_coef():
    c = pd.read_csv(RESULTS_DIR / "page_model_coefficients.csv").head(15).iloc[::-1]
    fig, ax = plt.subplots(figsize=(5.6, 4.2))
    ax.barh(c["feature"], c["coefficient"], color=[BAD if v > 0 else SAFE for v in c["coefficient"]], height=0.6)
    ax.axvline(0, color=MUTED, lw=0.8)
    ax.set_xlabel("Standardised coefficient (+ = towards phishing)")
    ax.set_title("Stage-2 page-evidence weights (top 15)")
    ax.grid(axis="y", visible=False)
    save(fig, "fig_page_coefficients.png")


def fig_tau_alpha(pr):
    t = pd.DataFrame(pr["tau_curve"])
    fig, axes = plt.subplots(1, 2, figsize=(7.4, 2.9))
    ax = axes[0]
    ax.plot(t["tau"], t["escalation_rate"] * 100, color=S2, lw=2, marker="o", ms=3.5)
    ax.axvline(pr["tau"], color=MUTED, lw=0.8, ls="--")
    ax.text(pr["tau"], 5, f"  chosen τ = {pr['tau']}", color=INK, fontsize=8)
    ax.set_xlabel("Escalation threshold τ")
    ax.set_ylabel("URLs sent to Stage 2 (%)")
    ax.set_title("Workload of the investigator")
    ax.set_ylim(0, 105)
    ax = axes[1]
    ax.plot(t["tau"], t["recall"] * 100, color=S1, lw=2, marker="o", ms=3.5, label="Recall")
    ax.plot(t["tau"], t["f1"] * 100, color=S3, lw=2, marker="s", ms=3.5, label="F1-score")
    ax.axvline(pr["tau"], color=MUTED, lw=0.8, ls="--")
    ax.set_xlabel("Escalation threshold τ")
    ax.set_ylabel("Validation score (%)")
    ax.set_title("Detection quality")
    ax.legend(loc="lower left")
    save(fig, "fig_tau_tradeoff.png")

    a = pd.DataFrame(pr["alpha_curve"])
    fig, ax = plt.subplots(figsize=(4.6, 2.8))
    ax.plot(a["alpha"], a["f1"] * 100, color=S1, lw=2, marker="o", ms=3.5)
    ax.axvline(pr["alpha"], color=MUTED, lw=0.8, ls="--")
    ax.text(pr["alpha"], a["f1"].min() * 100 + 0.5, f"  chosen α = {pr['alpha']}", fontsize=8, color=INK)
    ax.set_xlabel("URL weight α in the fusion")
    ax.set_ylabel("Validation F1 (%)")
    ax.set_title("Choosing the fusion weight")
    save(fig, "fig_alpha_curve.png")


def fig_pipeline(pr):
    c = pd.DataFrame(pr["comparison"])
    fig, ax = plt.subplots(figsize=(7.0, 3.0))
    x = np.arange(len(c))
    for k, (m, col, h) in enumerate((("precision", S1, ""), ("recall", S2, "///"), ("f1", S3, "..."))):
        ax.bar(x + (k - 1) * 0.26, c[m] * 100, width=0.24, color=col, hatch=h, edgecolor="white", linewidth=0.5,
               label=m.capitalize() if m != "f1" else "F1-score")
        for xi, v in zip(x, c[m] * 100):
            ax.text(xi + (k - 1) * 0.26, v + 0.4, f"{v:.1f}", ha="center", fontsize=6.8, color=INK, rotation=90)
    ax.set_xticks(x, [v.replace(" (URL model)", "\n(URL model)").replace(", always", ",\nalways").replace(" two-stage", "\ntwo-stage") for v in c["variant"]], fontsize=8.5)
    ax.set_ylim(max(0, (c[["precision", "recall", "f1"]].values.min() * 100) - 8), 104)
    ax.set_ylabel("Test score (%)")
    ax.set_title("Two-stage pipeline vs. single sources of evidence (PhiUSIIL test split)")
    ax.legend(loc="upper left", ncol=3, bbox_to_anchor=(0, -0.22))
    save(fig, "fig_pipeline_comparison.png")


def fig_evasion(pr):
    e = pd.DataFrame(pr["evasion"])
    names = {"original": "Original\nURLs", "https_www": "Add https://\n+ www.", "root_only": "Host only\n(https://www.host/)",
             "keyword_strip": "Remove phishing\nkeywords"}
    fig, ax = plt.subplots(figsize=(7.0, 3.0))
    x = np.arange(len(e))
    series = (("url_model_full_features", S1, "", "URL model, all 42 features"),
              ("url_model_deployed", S2, "///", "URL model, deployed 40 features"),
              ("two_stage", S3, "...", "Phishora AI two-stage"))
    for k, (col, c, h, lab) in enumerate(series):
        ax.bar(x + (k - 1) * 0.26, e[col] * 100, width=0.24, color=c, hatch=h, edgecolor="white", linewidth=0.5, label=lab)
        for xi, v in zip(x, e[col] * 100):
            ax.text(xi + (k - 1) * 0.26, v + 1, f"{v:.0f}", ha="center", fontsize=7, color=INK)
    ax.set_xticks(x, [names[m] for m in e["transformation"]], fontsize=8.5)
    ax.set_ylabel("Phishing URLs detected (%)")
    ax.set_ylim(0, 112)
    ax.set_title("Detection rate under URL-evasion transformations (5,000 phishing test URLs)")
    ax.legend(loc="upper left", ncol=3, bbox_to_anchor=(0, -0.24), fontsize=8)
    save(fig, "fig_evasion.png")


def fig_score_hist():
    s = np.load(RESULTS_DIR / "pipeline_test_scores.npy")
    y = np.load(RESULTS_DIR / "pipeline_test_labels.npy")
    fig, ax = plt.subplots(figsize=(6.4, 2.8))
    bins = np.linspace(0, 100, 41)
    ax.hist(s[y == 0], bins=bins, color=S1, alpha=0.85, label="Legitimate pages")
    ax.hist(s[y == 1], bins=bins, color=S2, alpha=0.75, label="Phishing pages")
    ax.set_yscale("log")
    for v, lab, ha, dx, yy in ((35, "Safe | Suspicious", "left", 0.8, 3000), (65, "Suspicious | Phishing", "right", -0.8, 150)):
        ax.axvline(v, color=MUTED, lw=0.8, ls="--")
        ax.text(v + dx, yy, lab, fontsize=7.5, color=INK, ha=ha)
    ax.set_xlabel("Phishora risk score")
    ax.set_ylabel("URLs (log scale)")
    ax.set_title("Risk-score distribution on the test split")
    ax.legend(loc="upper left", ncol=2, bbox_to_anchor=(0, -0.2))
    save(fig, "fig_score_distribution.png")


def fig_external(res):
    d = res[res.feature_set == "DEPLOY"].set_index("model").loc[["logreg", "dtree", "rf", "svm", "xgb"]]
    fig, ax = plt.subplots(figsize=(5.2, 2.6))
    ax.bar(["LR", "DT", "RF", "SVM", "XGB"], d["external_recall"] * 100, color=S1, width=0.5)
    for i, v in enumerate(d["external_recall"] * 100):
        ax.text(i, v + 0.3, f"{v:.1f}", ha="center", fontsize=8.5, color=INK)
    ax.set_ylim(80, 101)
    ax.set_ylabel("Detected (%)")
    ax.set_title("Recall on 10,000 unseen 2026 phishing URLs")
    save(fig, "fig_external_recall.png")


def main():
    df, X, _, _ = load_url_features()
    res = pd.read_csv(RESULTS_DIR / "stage1_results.csv")
    pr = json.load(open(RESULTS_DIR / "pipeline_results.json"))
    chosen = json.load(open(RESULTS_DIR / "chosen_model.json"))["chosen_model"]
    fig_dataset()
    fig_stage1(res)
    fig_roc(df)
    r = res[(res.feature_set == "DEPLOY") & (res.model == chosen)].iloc[0]
    plot_cm(np.array([[r.tn, r.fp], [r.fn, r.tp]]), f"Stage 1: {MODEL_LABELS[chosen]}", "fig_cm_stage1.png")
    s = np.load(RESULTS_DIR / "pipeline_test_scores.npy")
    y = np.load(RESULTS_DIR / "pipeline_test_labels.npy")
    plot_cm(confusion_matrix(y, (s >= 50).astype(int)), "Phishora AI two-stage", "fig_cm_pipeline.png")
    fig_shap(df, X)
    fig_page_coef()
    fig_tau_alpha(pr)
    fig_pipeline(pr)
    fig_evasion(pr)
    fig_score_hist()
    fig_external(res)


if __name__ == "__main__":
    main()
