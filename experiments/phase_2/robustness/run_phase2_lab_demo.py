"""Run the Phase 2 complete pipeline against the synthetic test lab (system testing).

Starts demo_site/lab_server.py in a background thread, routes the lab host
names to it, analyses every lab URL in 'auto' and 'always' mode with Phase 2 models,
and writes experiments/phase_2/robustness/phase2_lab_results.json.
"""

from __future__ import annotations

import json
import os
import statistics
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai"))
sys.path.insert(0, str(ROOT / "2 Source Code" / "phishora_ai" / "demo_site"))

import lab_server  # noqa: E402
from werkzeug.serving import make_server  # noqa: E402

from phishora.pipeline import PhishoraAnalyzer  # noqa: E402
from phishora.portable import PortableLogReg, load_xgb

PORT = 8769
os.environ["PHISHORA_ALLOW_PRIVATE"] = "1"
os.environ["PHISHORA_LAB_HOSTS"] = lab_server.lab_hosts_env(PORT)

OUT_DIR = ROOT / "experiments" / "phase_2" / "robustness"
FINAL_DIR = ROOT / "experiments" / "phase_2" / "final_models"

CASES = [
    ("TC-S01", "http://www.campuslibrary.org/", "Safe", "Benign institutional page"),
    ("TC-S02", "http://secure-paypa1-login.xyz/signin/verify.php", "Phishing", "Look-alike domain + brand login form"),
    ("TC-S03", "http://www.northwind-traders.com/account/", "Phishing", "Clean-looking URL hosting a credential form"),
    ("TC-S04", "http://account-verify-update.top/", "Phishing", "Obfuscated script, pop-up and JS redirect"),
    ("TC-S05", "http://go-short.link/x7Kp2", "Phishing", "Cross-domain redirect to a phishing page"),
]


def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    srv = make_server("127.0.0.1", PORT, lab_server.app)
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    an = PhishoraAnalyzer()
    # Inject Phase 2 models
    if (FINAL_DIR / "url_model.json").exists():
        an.url_model = load_xgb(FINAL_DIR / "url_model.json")
    if (FINAL_DIR / "page_model.json").exists():
        an.page_model = PortableLogReg.from_json(FINAL_DIR / "page_model.json")

    out = []
    print("\nRunning Phase 2 Synthetic Lab System Demo:")
    for cid, url, expected, desc in CASES:
        for mode in ("auto", "always"):
            times = []
            for _ in range(3):
                r = an.analyze(url, deep=mode)
                times.append(r["total_ms"])
            passed = (r["verdict"] == expected)
            out.append({
                "id": cid,
                "url": url,
                "mode": mode,
                "expected": expected,
                "description": desc,
                "verdict": r["verdict"],
                "score": r["score"],
                "p_url": r["p_url"],
                "p_page": r["p_page"],
                "stage2_run": r["stage2_run"],
                "fetched": r["stage2_fetched"],
                "indicators": [i["code"] for i in (r["page"] or {}).get("indicators", [])],
                "redirects": len((r["page"] or {}).get("redirect_chain", [None])) - 1 if r["page"] else 0,
                "median_total_ms": statistics.median(times),
                "stage1_ms": r["stage1_ms"],
                "pass": passed
            })
            print(f"  [{cid}] mode={mode:6s} | Verdict: {r['verdict']:8s} (Expected: {expected:8s}) | Score: {r['score']:5.1f} | Passed: {passed}")
    srv.shutdown()
    with open(OUT_DIR / "phase2_lab_results.json", "w") as fh:
        json.dump(out, fh, indent=2)
    print(f"\nSaved synthetic lab test results to {OUT_DIR / 'phase2_lab_results.json'}")


if __name__ == "__main__":
    main()
