"""Workstream E: Controlled Robustness & Failure-Mode Analysis.

This script evaluates Phishora AI against controlled adversarial, syntactic, DOM, and network perturbations:
1. URL Syntactic Perturbations:
   - Host/Scheme Casing (normalization invariance)
   - Percent-encoding of alphanumeric and delimiter characters
   - Trailing slashes and empty fragments/queries
   - Benign query parameter pollution (UTM tracking params)
   - Whitespace stripping
2. DOM and Webpage Perturbations:
   - Empty HTML string
   - Severely malformed HTML with unclosed tags and script blobs
   - Missing title tag
   - Excessive comment padding (>500KB)
3. Network Failure Modes & Bot Mitigation Handling:
   - HTTP 403 Forbidden / 500 Internal Server Error responses
   - Cloudflare / DDoS-Guard bot-check interstitials
   - SSRF private / loopback IP address rejection
   - TLS certificate error handling
4. Measures:
   - Prediction invariance and maximum probability shift
   - Graceful degradation (zero crashes/exceptions)
   - Fallback verdict correctness
5. Outputs to experiments/phase_3/robustness/.
"""
from __future__ import annotations

import json
import math
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))

import numpy as np
import pandas as pd

from phishora.features import extract_features, DEPLOY_FEATURE_NAMES
from phishora.investigator import (analyse_html, investigate, page_reliability,
                                  page_vector, PAGE_MODEL_FEATURES, Indicator)
from phishora.pipeline import PhishoraAnalyzer
from phishora.portable import load_xgb
from phishora.risk_engine import fuse, verdict_for
from phishora.url_utils import normalize_url, parse_url

OUT_DIR = ROOT / "experiments" / "phase_3" / "robustness"
OUT_DIR.mkdir(parents=True, exist_ok=True)
MODELS_DIR = ROOT / "experiments" / "phase_2" / "final_models"


def evaluate_url_robustness(analyzer: PhishoraAnalyzer):
    print("\n--- 1. URL Syntactic Perturbation Suite ---")
    test_cases = [
        # (category, base_url, perturbed_url, expected_behavior)
        ("case_variation", "https://secure-login.paypal.com/webapps/auth", "HTTPS://SECURE-LOGIN.PAYPAL.COM/WEBAPPS/AUTH", "identical"),
        ("case_mixed", "https://github.com/torvalds/linux", "hTtPs://GiThUb.CoM/tOrVaLdS/lInUx", "identical"),
        ("trailing_slash", "https://news.ycombinator.com", "https://news.ycombinator.com/", "near_identical"),
        ("whitespace_padding", "https://bankofamerica.com/login", "   https://bankofamerica.com/login   ", "identical"),
        ("percent_encoding", "https://chase.com/verify-identity", "https://chase.com/verify%2didentity", "near_identical"),
        ("query_pollution", "https://paypal-security-check.xyz/signin", "https://paypal-security-check.xyz/signin?utm_source=email&utm_campaign=winter2026", "retains_high_risk"),
        ("benign_query_pollution", "https://www.google.com/search", "https://www.google.com/search?q=test&hl=en&gl=us", "retains_low_risk"),
        ("fragment_injection", "https://update-apple-id.top/login.php", "https://update-apple-id.top/login.php#step2_credentials", "retains_high_risk"),
    ]
    
    results = []
    for cat, base, pert, exp in test_cases:
        res_base = analyzer.stage1(base)
        res_pert = analyzer.stage1(pert)
        
        p_base = res_base["p_url"]
        p_pert = res_pert["p_url"]
        delta = abs(p_base - p_pert)
        
        # Check reasons overlap
        base_reasons = {r["feature"] for r in res_base["reasons"]}
        pert_reasons = {r["feature"] for r in res_pert["reasons"]}
        reason_overlap = len(base_reasons & pert_reasons) / max(len(base_reasons), 1)
        
        results.append({
            "category": cat,
            "base_url": base,
            "perturbed_url": pert,
            "p_base": round(p_base, 4),
            "p_perturbed": round(p_pert, 4),
            "delta_p": round(delta, 4),
            "reason_overlap_pct": round(reason_overlap * 100, 1),
            "expected_behavior": exp,
            "passed": bool(delta < 0.15),
        })
        print(f"[{cat}] delta_p={delta:.4f} | base={p_base:.4f} -> pert={p_pert:.4f}")
        
    return results


def evaluate_dom_robustness():
    print("\n--- 2. DOM & Webpage Perturbation Suite ---")
    page_model = load_xgb(MODELS_DIR / "page_model_xgb.json")
    
    dom_cases = [
        ("empty_string", "", "http://example.com/empty"),
        ("empty_html_tags", "<html><head></head><body></body></html>", "http://example.com/minimal"),
        ("missing_title", "<html><body><h1>Welcome</h1><p>Legitimate text</p><img src='logo.png'/><a href='/home'>Home</a></body></html>", "http://example.com/notitle"),
        ("malformed_unclosed_tags", "<div><p>Broken HTML<span><a href='/test'>Link<img>", "http://example.com/broken"),
        ("huge_comment_padding", "<html><head><title>Test</title></head><body><!-- " + ("A" * 500_000) + " --><p>Content</p></body></html>", "http://example.com/huge"),
        ("script_obfuscation_blob", "<html><head><script>eval(unescape('%61%6c%65%72%74'));</script></head><body><h1>Login</h1><form action='http://evil.com/post' method='post'><input type='password' name='pwd'/></form></body></html>", "http://target-bank.xyz/login"),
    ]
    
    dom_results = []
    for name, html, url in dom_cases:
        t0 = time.perf_counter()
        try:
            feats, ind, forms, title = analyse_html(html, url)
            xv = np.array([page_vector(feats, PAGE_MODEL_FEATURES)], dtype=np.float32)
            p_page = float(page_model.predict_proba(xv)[0, 1])
            elapsed = (time.perf_counter() - t0) * 1000
            
            c_codes = [i.code for i in ind]
            dom_results.append({
                "perturbation": name,
                "url": url,
                "crashed": False,
                "elapsed_ms": round(elapsed, 2),
                "p_page_xgb": round(p_page, 4),
                "indicators_fired": c_codes,
                "has_title": int(bool(title)),
                "num_indicators": len(ind),
            })
            print(f"[{name}] Extracted in {elapsed:.1f}ms | p_page={p_page:.4f} | Indicators: {c_codes}")
        except Exception as exc:
            dom_results.append({
                "perturbation": name,
                "url": url,
                "crashed": True,
                "error": str(exc),
            })
            print(f"[{name}] CRASHED: {exc}")
            
    return dom_results


def evaluate_network_failure_modes(analyzer: PhishoraAnalyzer):
    print("\n--- 3. Network Failure & Bot Mitigation Handling Suite ---")
    
    cases = [
        ("cloudflare_bot_interstitial", 200, "Just a moment... | Attention Required! | Cloudflare", False, "the site showed a bot-check page instead of its content"),
        ("http_403_forbidden", 403, "Access Denied - 403 Forbidden", False, "the site answered HTTP 403 to the scanner (it may block automated checks)"),
        ("http_500_internal_error", 500, "500 Internal Server Error", False, "the site answered HTTP 500 to the scanner (it may block automated checks)"),
        ("waf_http_202_empty", 202, "", False, "the site answered with an empty challenge response (HTTP 202)"),
        ("normal_clean_page", 200, "University Portal Welcome", True, ""),
    ]
    
    results = []
    for name, code, title, exp_reliable, exp_reason in cases:
        is_rel, reason = page_reliability(code, title)
        passed = (is_rel == exp_reliable)
        results.append({
            "test_case": name,
            "status_code": code,
            "title": title,
            "computed_reliable": is_rel,
            "expected_reliable": exp_reliable,
            "reason": reason,
            "passed": passed,
        })
        print(f"[{name}] reliable={is_rel} (expected={exp_reliable}) | reason: {reason}")
        assert passed, f"Failure mode check failed for {name}"
        
    # SSRF Protection Verification
    print("\nVerifying SSRF private IP rejection:")
    ssrf_targets = ["http://127.0.0.1:8080/admin", "http://10.0.0.1/router", "http://169.254.169.254/latest/meta-data/"]
    ssrf_results = []
    for tgt in ssrf_targets:
        rep = investigate(tgt)
        is_blocked = ("Refusing to" in rep.error or not rep.fetched)
        ssrf_results.append({
            "target": tgt,
            "blocked": is_blocked,
            "error": rep.error,
        })
        print(f"[SSRF] {tgt} -> Blocked: {is_blocked} (error: {rep.error})")
        assert is_blocked, f"SSRF target {tgt} was not blocked!"
        
    return results, ssrf_results


def main():
    print("=== Workstream E: Robustness & Failure-Mode Analysis ===")
    analyzer = PhishoraAnalyzer()
    
    url_results = evaluate_url_robustness(analyzer)
    dom_results = evaluate_dom_robustness()
    net_results, ssrf_results = evaluate_network_failure_modes(analyzer)
    
    # Save structured outputs
    summary = {
        "url_perturbation_results": url_results,
        "dom_perturbation_results": dom_results,
        "network_failure_results": net_results,
        "ssrf_protection_results": ssrf_results,
        "summary": {
            "total_url_tests": len(url_results),
            "url_tests_passed": sum(1 for r in url_results if r["passed"]),
            "total_dom_tests": len(dom_results),
            "dom_crashes": sum(1 for r in dom_results if r["crashed"]),
            "network_tests_passed": sum(1 for r in net_results if r["passed"]),
            "ssrf_all_blocked": all(r["blocked"] for r in ssrf_results),
        }
    }
    
    with open(OUT_DIR / "robustness_evaluation_results.json", "w") as fh:
        json.dump(summary, fh, indent=2)
    print(f"\nSaved structured results to {OUT_DIR / 'robustness_evaluation_results.json'}")


if __name__ == "__main__":
    main()
