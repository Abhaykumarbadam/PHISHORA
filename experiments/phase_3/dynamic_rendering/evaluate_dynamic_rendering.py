"""Workstream A: Dynamic Webpage Rendering & Feature-Distribution Correction.

This script:
1. Implements:
   - Passive HTTP extraction (Baseline)
   - Unconditional Headless Chrome rendering
   - Adaptive / Conditional Browser Fallback (triggers only on incomplete dynamic shells)
2. Detects unrendered client-side SPAs using:
   - Empty SPA root containers (#root, #app, <app-root>, #__next, #__nuxt)
   - <noscript> JavaScript execution warnings
   - High script-to-content ratio with zero links/images
3. Extracts the identical 25 active DOM features.
4. Compares feature distributions and model risk scores (PortableLogReg & XGBoost).
5. Evaluates latency, false positive reduction, and security preservation.
6. Outputs machine-readable results to experiments/phase_3/dynamic_rendering/
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import numpy as np
import pandas as pd
from bs4 import BeautifulSoup

from phishora.investigator import (PAGE_MODEL_FEATURES, analyse_html,
                                  page_vector)
from phishora.portable import PortableLogReg, load_xgb

CHROME_PATH = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
FIXTURES_DIR = ROOT / "experiments" / "phase_3" / "dynamic_rendering" / "fixtures"
OUT_DIR = ROOT / "experiments" / "phase_3" / "dynamic_rendering"
MODELS_DIR = ROOT / "experiments" / "phase_2" / "final_models"

SPA_CONTAINER_SELECTORS = [
    "#root", "#app", "#main-content", "#__next", "#__nuxt", "app-root"
]
NOSCRIPT_JS_PATTERNS = re.compile(
    r"(enable javascript|javascript is required|javascript is disabled|requires javascript|please enable javascript)",
    re.I
)


def detect_unrendered_spa(html: str, soup: BeautifulSoup) -> tuple[bool, str]:
    """Heuristic detector: returns True if HTML appears to be an unrendered SPA shell."""
    if not html:
        return False, "empty_html"

    # Check 1: Explicit <noscript> JavaScript requirement warning
    noscript_tags = soup.find_all("noscript")
    for ns in noscript_tags:
        text = ns.get_text()
        if NOSCRIPT_JS_PATTERNS.search(text):
            return True, "noscript_js_warning"

    # Check 2: Known SPA root mounting point that is currently empty or minimal
    for sel in SPA_CONTAINER_SELECTORS:
        container = soup.select_one(sel)
        if container is not None:
            # Check if container has almost zero inner elements
            inner_tags = container.find_all(True)
            if len(inner_tags) <= 2:
                # Confirm scripts are present
                if len(soup.find_all("script")) >= 1:
                    return True, f"empty_spa_container_{sel}"

    # Check 3: Script present but near-zero body content (zero links, zero images, < 200 text chars)
    body = soup.body
    if body:
        body_text = body.get_text(strip=True)
        num_links = len(body.find_all("a"))
        num_images = len(body.find_all("img"))
        num_scripts = len(soup.find_all("script"))
        if num_scripts >= 1 and num_links == 0 and num_images == 0 and len(body_text) < 200:
            return True, "low_content_high_script_ratio"

    return False, "complete_or_static"


def render_with_headless_chrome(html: str, timeout_s: float = 6.0) -> tuple[str, float]:
    """Render dynamic HTML using native headless Chrome --dump-dom."""
    t0 = time.perf_counter()
    data_url = "data:text/html;charset=utf-8," + html.replace("#", "%23")
    try:
        res = subprocess.run(
            [CHROME_PATH, "--headless=new", "--no-sandbox", "--disable-gpu", "--dump-dom", data_url],
            capture_output=True,
            text=True,
            timeout=timeout_s
        )
        elapsed = (time.perf_counter() - t0) * 1000
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout, elapsed
        return html, elapsed
    except (subprocess.TimeoutExpired, Exception):
        elapsed = (time.perf_counter() - t0) * 1000
        return html, elapsed


def evaluate_fixture(file_path: Path, logreg_model: PortableLogReg, xgb_model, dummy_url: str):
    raw_html = file_path.read_text(encoding="utf-8")
    is_phish = "phish" in file_path.name.lower()
    soup_raw = BeautifulSoup(raw_html, "html.parser")

    # 1. Mode: Passive HTTP Extraction
    t0 = time.perf_counter()
    feats_passive, _, _, _ = analyse_html(raw_html, dummy_url)
    t_passive = (time.perf_counter() - t0) * 1000
    vec_passive = np.array([page_vector(feats_passive, PAGE_MODEL_FEATURES)], dtype=float)
    p_lr_passive = float(logreg_model.predict_proba(vec_passive)[0, 1])
    p_xgb_passive = float(xgb_model.predict_proba(vec_passive)[0, 1])

    # 2. Check SPA detection
    needs_render, reason = detect_unrendered_spa(raw_html, soup_raw)

    # 3. Mode: Unconditional Browser Render
    t0 = time.perf_counter()
    rendered_html, render_dur_ms = render_with_headless_chrome(raw_html)
    feats_rendered, _, _, _ = analyse_html(rendered_html, dummy_url)
    t_rendered_total = (time.perf_counter() - t0) * 1000
    vec_rendered = np.array([page_vector(feats_rendered, PAGE_MODEL_FEATURES)], dtype=float)
    p_lr_rendered = float(logreg_model.predict_proba(vec_rendered)[0, 1])
    p_xgb_rendered = float(xgb_model.predict_proba(vec_rendered)[0, 1])

    # 4. Mode: Conditional / Adaptive Fallback
    t0 = time.perf_counter()
    if needs_render:
        adaptive_html, _ = render_with_headless_chrome(raw_html)
        adaptive_feats, _, _, _ = analyse_html(adaptive_html, dummy_url)
        render_triggered = True
    else:
        adaptive_html = raw_html
        adaptive_feats = feats_passive
        render_triggered = False
    t_adaptive = (time.perf_counter() - t0) * 1000
    vec_adaptive = np.array([page_vector(adaptive_feats, PAGE_MODEL_FEATURES)], dtype=float)
    p_lr_adaptive = float(logreg_model.predict_proba(vec_adaptive)[0, 1])
    p_xgb_adaptive = float(xgb_model.predict_proba(vec_adaptive)[0, 1])

    return {
        "fixture": file_path.name,
        "is_phishing_ground_truth": is_phish,
        "needs_browser_render": needs_render,
        "detection_reason": reason,
        "passive": {
            "elapsed_ms": t_passive,
            "num_images": feats_passive.get("num_images", 0),
            "num_self_refs": feats_passive.get("num_self_refs", 0),
            "num_external_refs": feats_passive.get("num_external_refs", 0),
            "has_copyright": feats_passive.get("has_copyright", 0),
            "p_phish_logreg": p_lr_passive,
            "p_phish_xgb": p_xgb_passive,
            "verdict_logreg": "Phishing" if p_lr_passive >= 0.50 else "Safe",
            "verdict_xgb": "Phishing" if p_xgb_passive >= 0.50 else "Safe",
        },
        "rendered": {
            "elapsed_ms": t_rendered_total,
            "num_images": feats_rendered.get("num_images", 0),
            "num_self_refs": feats_rendered.get("num_self_refs", 0),
            "num_external_refs": feats_rendered.get("num_external_refs", 0),
            "has_copyright": feats_rendered.get("has_copyright", 0),
            "p_phish_logreg": p_lr_rendered,
            "p_phish_xgb": p_xgb_rendered,
            "verdict_logreg": "Phishing" if p_lr_rendered >= 0.50 else "Safe",
            "verdict_xgb": "Phishing" if p_xgb_rendered >= 0.50 else "Safe",
        },
        "adaptive_fallback": {
            "browser_invoked": render_triggered,
            "elapsed_ms": t_adaptive,
            "p_phish_logreg": p_lr_adaptive,
            "p_phish_xgb": p_xgb_adaptive,
            "verdict_logreg": "Phishing" if p_lr_adaptive >= 0.50 else "Safe",
            "verdict_xgb": "Phishing" if p_xgb_adaptive >= 0.50 else "Safe",
            "correct_classification": (p_lr_adaptive >= 0.50) == is_phish
        }
    }


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print("=" * 70)
    print("WORKSTREAM A: DYNAMIC WEBPAGE RENDERING & DISTRIBUTION CORRECTION")
    print("=" * 70)

    # Load models
    logreg = PortableLogReg.from_json(MODELS_DIR / "page_model.json")
    xgb_page = load_xgb(MODELS_DIR / "page_model_xgb.json")

    fixture_files = sorted(list(FIXTURES_DIR.glob("*.html")))
    print(f"Evaluating {len(fixture_files)} controlled fixtures:")
    for f in fixture_files:
        print(" -", f.name)

    results = []
    dummy_url = "http://www.example-domain.org/app"
    for f in fixture_files:
        res = evaluate_fixture(f, logreg, xgb_page, dummy_url)
        results.append(res)

    # Comparison summary table
    table_rows = []
    for r in results:
        table_rows.append({
            "fixture": r["fixture"],
            "ground_truth": "Phishing" if r["is_phishing_ground_truth"] else "Legitimate",
            "detected_as_spa": r["needs_browser_render"],
            "passive_p_phish": f"{r['passive']['p_phish_logreg']:.3f}",
            "passive_verdict": r["passive"]["verdict_logreg"],
            "rendered_p_phish": f"{r['rendered']['p_phish_logreg']:.3f}",
            "rendered_verdict": r["rendered"]["verdict_logreg"],
            "adaptive_invoked_browser": r["adaptive_fallback"]["browser_invoked"],
            "adaptive_verdict": r["adaptive_fallback"]["verdict_logreg"],
            "correct": r["adaptive_fallback"]["correct_classification"],
            "passive_ms": f"{r['passive']['elapsed_ms']:.1f}",
            "adaptive_ms": f"{r['adaptive_fallback']['elapsed_ms']:.1f}"
        })

    summary_df = pd.DataFrame(table_rows)
    print("\n--- COMPARISON ACROSS EXTRACTION STRATEGIES ---")
    print(summary_df.to_string(index=False))

    summary_df.to_csv(OUT_DIR / "dynamic_rendering_comparison.csv", index=False)
    with open(OUT_DIR / "dynamic_rendering_results.json", "w") as jf:
        json.dump(results, jf, indent=2)

    print(f"\nSaved evaluation metrics and JSON artifacts to {OUT_DIR}")


if __name__ == "__main__":
    main()
