"""End-to-end Phishora AI analysis pipeline (the 8-step workflow of Chapter 4)."""
from __future__ import annotations

import json
import os
import time
from dataclasses import asdict
from pathlib import Path

import numpy as np

from . import config
from .explain import contributions, top_reasons
from .features import extract_features
from .investigator import NETWORK_INDICATORS, PAGE_MODEL_FEATURES, investigate, page_vector
from .models import MODEL_LABELS, load
from .portable import PortableLogReg, load_xgb
from .risk_engine import fuse
from .url_utils import InvalidURLError, parse_url


class PhishoraAnalyzer:
    def __init__(self, model_dir=None, page_model_type: str | None = None):
        model_dir = Path(model_dir) if model_dir is not None else config.MODEL_DIR
        meta_path = model_dir / "url_model_meta.json"
        if meta_path.exists() and (model_dir / "url_model.json").exists():
            # portable, library-version-independent files (preferred)
            with open(meta_path, "r", encoding="utf-8") as fh:
                meta = json.load(fh)
            self.url_model = load_xgb(model_dir / "url_model.json")
            self.url_model_name, self.url_features = meta["name"], meta["features"]
        else:
            art = load(model_dir / "url_model.joblib")
            self.url_model, self.url_model_name, self.url_features = art["model"], art["name"], art["features"]

        local_cfg = {}
        cfg_path = model_dir / "risk_config.json"
        if cfg_path.exists():
            with open(cfg_path, "r", encoding="utf-8") as fh:
                local_cfg = json.load(fh)

        if page_model_type is not None:
            selected_page_type = str(page_model_type).strip().lower()
        elif os.environ.get("PHISHORA_PAGE_MODEL"):
            selected_page_type = os.environ["PHISHORA_PAGE_MODEL"].strip().lower()
        elif "PAGE_MODEL_TYPE" in local_cfg:
            selected_page_type = str(local_cfg["PAGE_MODEL_TYPE"]).strip().lower()
        else:
            selected_page_type = str(config.get("PAGE_MODEL_TYPE")).strip().lower()

        if selected_page_type == "xgb":
            xgb_path = model_dir / "page_model_xgb.json"
            if not xgb_path.exists():
                raise FileNotFoundError(f"Configured Stage-2 XGBoost model not found: {xgb_path}")
            self.page_model = load_xgb(xgb_path, features=PAGE_MODEL_FEATURES)
            self.page_features = list(PAGE_MODEL_FEATURES)
            n_feat = self.page_model.get_booster().num_features()
            if n_feat != len(self.page_features):
                raise ValueError(f"Stage-2 XGBoost expects {n_feat} features, got {len(self.page_features)}")
            self.page_model_name = "page_xgb"
        elif selected_page_type == "logreg":
            if (model_dir / "page_model.json").exists():
                self.page_model = PortableLogReg.from_json(model_dir / "page_model.json")
                self.page_features = self.page_model.features or list(PAGE_MODEL_FEATURES)
            elif (model_dir / "page_model.joblib").exists():
                page = load(model_dir / "page_model.joblib")
                self.page_model, self.page_features = page["model"], page.get("features", list(PAGE_MODEL_FEATURES))
            else:
                raise FileNotFoundError(f"Configured Stage-2 Logistic Regression model not found in {model_dir}")
            if len(self.page_features) != len(PAGE_MODEL_FEATURES):
                raise ValueError(f"Stage-2 LogReg expects {len(self.page_features)} features, got {len(PAGE_MODEL_FEATURES)}")
            self.page_model_name = "page_lr"
        else:
            raise ValueError(f"Unsupported Stage-2 PAGE_MODEL_TYPE: {selected_page_type!r}")

        self.escalation = float(local_cfg.get("ESCALATION_THRESHOLD", config.get("ESCALATION_THRESHOLD")))

    # ------------------------------------------------------------------ stage 1
    def stage1(self, url: str) -> dict:
        t0 = time.perf_counter()
        feats = extract_features(url)
        x = np.array([[feats[f] for f in self.url_features]], dtype=float)
        p = float(self.url_model.predict_proba(x)[0, 1])
        contrib = contributions(self.url_model, self.url_model_name, x[0])
        reasons = top_reasons(self.url_features, x[0], contrib, k=6)
        return {"p_url": p, "features": feats, "reasons": reasons,
                "elapsed_ms": (time.perf_counter() - t0) * 1000}

    # ------------------------------------------------------------------ stage 2
    def stage2(self, url: str) -> dict:
        report = investigate(url)
        out = {"report": report.to_dict(), "p_page": None, "reasons": []}
        if report.fetched and not report.page_reliable:
            # an error or bot-check page says nothing about the real site: keep only
            # connection-level evidence and decide on the address
            report.indicators = [i for i in report.indicators if i.code in NETWORK_INDICATORS]
            out["report"] = report.to_dict()
        elif report.fetched:
            xv = np.array([page_vector(report.features, self.page_features)], dtype=float)
            out["p_page"] = float(self.page_model.predict_proba(xv)[0, 1])
            contrib = contributions(self.page_model, self.page_model_name, xv[0])
            out["reasons"] = top_reasons(self.page_features, xv[0], contrib, k=6)
        return out, report

    # ------------------------------------------------------------------ full
    def analyze(self, raw_url: str, deep: str = "auto") -> dict:
        """deep = 'auto' (escalate only if needed) | 'always' | 'never'."""
        t0 = time.perf_counter()
        try:
            url = parse_url(raw_url).url
        except InvalidURLError as exc:
            return {"ok": False, "error": str(exc), "input": raw_url}
        s1 = self.stage1(url)
        escalate = deep == "always" or (deep == "auto" and s1["p_url"] >= self.escalation)
        s2, indicators = None, []
        p_page = None
        if escalate:
            s2, report = self.stage2(url)
            indicators = report.indicators
            p_page = s2["p_page"]
        risk = fuse(s1["p_url"], p_page, indicators)
        notes = []
        if not escalate:
            notes.append("Stage 1 judged the URL low-risk, so the page was not fetched.")
        elif s2 and not s2["report"]["fetched"]:
            notes.append("The page could not be fetched (" + (s2["report"]["error"] or "unknown error")
                         + "); the decision is based on the URL only.")
        elif s2 and not s2["report"]["page_reliable"]:
            notes.append("The page content was not used because " + s2["report"]["unreliable_reason"]
                         + "; the decision is based on the address and the connection only.")
        return {
            "ok": True, "input": raw_url, "url": url,
            "score": risk.score, "verdict": risk.verdict,
            "p_url": round(s1["p_url"], 4), "p_page": None if p_page is None else round(p_page, 4),
            "stage2_run": escalate, "stage2_fetched": bool(s2 and s2["report"]["fetched"]),
            "rule_points": risk.rule_points, "rule_reasons": risk.reasons,
            "url_reasons": s1["reasons"], "page_reasons": s2["reasons"] if s2 else [],
            "page": s2["report"] if s2 else None, "url_features": s1["features"],
            "notes": notes, "model": self.url_model_name,
            "page_model": self.page_model_name,
            "model_label": MODEL_LABELS.get(self.url_model_name, self.url_model_name),
            "stage1_ms": round(s1["elapsed_ms"], 2),
            "total_ms": round((time.perf_counter() - t0) * 1000, 1),
            "risk": asdict(risk),
        }
