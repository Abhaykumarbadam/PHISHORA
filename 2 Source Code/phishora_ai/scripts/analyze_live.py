"""Analyse pages fetched by live_fetch.py (or live_fetch.ps1) with the Phishora pipeline.

Usage: python scripts/analyze_live.py <fetch_folder> <urls_meta.csv> <tag>
Writes results/live_<tag>.csv and results/live_<tag>_summary.json.

Two systems are scored on every page:
  * baseline - the first version: 27 page features (incl. line counts), page always used;
  * final    - 25 formatting-independent page features, and page content ignored when the
               scanner received an error or bot-check page (reliability gate).
"""
from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd

from common import RESULTS_DIR
from phishora import config
from phishora.features import extract_features
from phishora.investigator import (NETWORK_INDICATORS, PAGE_FEATURE_NAMES, Indicator, _html_charset,
                                   analyse_html, page_reliability, page_vector)
from phishora.pipeline import PhishoraAnalyzer
from phishora.portable import PortableLogReg
from phishora.risk_engine import fuse


def decode(raw: bytes, charset: str) -> str:
    for enc in (charset or "utf-8", "utf-8", "latin-1"):
        try:
            return raw.decode(enc, errors="replace")
        except LookupError:
            continue
    return raw.decode("utf-8", errors="replace")


def main():
    folder, listing, tag = Path(sys.argv[1]), pd.read_csv(sys.argv[2]), sys.argv[3]
    meta = {m["idx"]: m for m in json.loads((folder / "meta.json").read_text(encoding="utf-8-sig"))}
    an = PhishoraAnalyzer()
    tau, alpha = float(config.get("ESCALATION_THRESHOLD")), float(config.get("URL_WEIGHT"))
    base_model = PortableLogReg.from_json(config.MODEL_DIR / "page_model_27feat.json")
    base_alpha = json.load(open(config.MODEL_DIR / "risk_config_27feat.json"))["URL_WEIGHT"]
    rows = []
    for idx, r in listing.reset_index(drop=True).iterrows():
        m = meta.get(idx, {})
        f = extract_features(r.url)
        p_url = float(an.url_model.predict_proba(np.array([[f[n] for n in an.url_features]], dtype=float))[0, 1])
        hp = folder / "html" / f"{idx:05d}.html.gz"
        row = {"url": r.url, "group": r.group, "p_url": p_url, "escalated": p_url >= tau,
               "fetched": (not m.get("error")) and hp.exists(), "status": m.get("status"),
               "error": m.get("error", "missing"), "elapsed_ms": m.get("elapsed_ms")}
        if row["fetched"]:
            raw = gzip.open(hp).read()
            html = decode(raw, _html_charset(m.get("content_type", ""), raw))
            feats, ind, forms, title = analyse_html(html, m["final_url"], requested_url=r.url)
            if m.get("tls_error"):
                ind.append(Indicator("TLS_CERTIFICATE_ERROR", "high", "invalid certificate", 10))
            if len(m.get("chain", [])) > 3:
                ind.append(Indicator("LONG_REDIRECT_CHAIN", "medium", "long chain", 4))
            reliable, why = page_reliability(row["status"], title)
            # baseline system
            p_base = float(base_model.predict_proba(np.array([page_vector(feats, PAGE_FEATURE_NAMES)]))[0, 1])
            base = fuse(p_url, p_base, ind, alpha=base_alpha)
            # final system
            p_page = float(an.page_model.predict_proba(np.array([page_vector(feats, an.page_features)]))[0, 1])
            if reliable:
                fin = fuse(p_url, p_page, ind, alpha=alpha)
            else:
                fin = fuse(p_url, None, [i for i in ind if i.code in NETWORK_INDICATORS], alpha=alpha)
            row.update({"reliable": reliable, "unreliable_reason": why, "title": title[:80],
                        "p_page_base": p_base, "score_base": base.score, "verdict_base": base.verdict,
                        "p_page": p_page if reliable else None, "score_final": fin.score, "verdict_final": fin.verdict,
                        "rule_points": fin.rule_points, "indicators": ";".join(i.code for i in ind),
                        **{f"pf_{k}": feats[k] for k in PAGE_FEATURE_NAMES}})
        rows.append(row)
    df = pd.DataFrame(rows)
    df.to_csv(RESULTS_DIR / f"live_{tag}.csv", index=False)
    ok = df[df.fetched].copy()
    ok["reliable"] = ok["reliable"].astype(bool)

    def block(d):
        return {"n": int(len(d)),
                "base_fp": float((d.score_base >= 50).mean()), "final_fp": float((d.score_final >= 50).mean()),
                "base_verdicts": d.verdict_base.value_counts(normalize=True).round(4).to_dict(),
                "final_verdicts": d.verdict_final.value_counts(normalize=True).round(4).to_dict()}
    summ = {"n_urls": int(len(df)), "n_fetched": int(len(ok)), "n_unreliable": int((~ok.reliable).sum()),
            "status_counts": ok.status.value_counts().to_dict(),
            "median_fetch_ms": float(ok.elapsed_ms.median()), "escalation_rate": float(df.escalated.mean()),
            "all": block(ok), "reliable_pages": block(ok[ok.reliable]), "unreliable_pages": block(ok[~ok.reliable]),
            "by_group": {g: block(ok[ok.group == g]) for g in ok.group.unique()}}
    (RESULTS_DIR / f"live_{tag}_summary.json").write_text(json.dumps(summ, indent=1, default=float))
    print(json.dumps({k: summ[k] for k in ("n_urls", "n_fetched", "n_unreliable", "all", "reliable_pages", "unreliable_pages")}, indent=1, default=float))


if __name__ == "__main__":
    main()
