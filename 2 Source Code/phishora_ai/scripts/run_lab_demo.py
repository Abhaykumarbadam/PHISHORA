"""Run the complete pipeline against the synthetic test lab (system testing).

Starts demo_site/lab_server.py in a background thread, routes the lab host
names to it, analyses every lab URL in 'auto' and 'always' mode and writes
results/lab_results.json (used for the system-test table and Stage-2 timing).
"""
from __future__ import annotations

import json
import os
import statistics
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "demo_site"))

import lab_server  # noqa: E402

PORT = 8765
os.environ["PHISHORA_ALLOW_PRIVATE"] = "1"
os.environ["PHISHORA_LAB_HOSTS"] = lab_server.lab_hosts_env(PORT)

from werkzeug.serving import make_server  # noqa: E402

from phishora.config import RESULTS_DIR  # noqa: E402
from phishora.pipeline import PhishoraAnalyzer  # noqa: E402

CASES = [
    ("TC-S01", "http://www.campuslibrary.org/", "Safe", "Benign institutional page"),
    ("TC-S02", "http://secure-paypa1-login.xyz/signin/verify.php", "Phishing", "Look-alike domain + brand login form"),
    ("TC-S03", "http://www.northwind-traders.com/account/", "Phishing", "Clean-looking URL hosting a credential form"),
    ("TC-S04", "http://account-verify-update.top/", "Phishing", "Obfuscated script, pop-up and JS redirect"),
    ("TC-S05", "http://go-short.link/x7Kp2", "Phishing", "Cross-domain redirect to a phishing page"),
]


def main():
    srv = make_server("127.0.0.1", PORT, lab_server.app)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    an = PhishoraAnalyzer()
    out = []
    for cid, url, expected, desc in CASES:
        for mode in ("auto", "always"):
            times = []
            for _ in range(5):
                r = an.analyze(url, deep=mode)
                times.append(r["total_ms"])
            out.append({"id": cid, "url": url, "mode": mode, "expected": expected, "description": desc,
                        "verdict": r["verdict"], "score": r["score"], "p_url": r["p_url"], "p_page": r["p_page"],
                        "stage2_run": r["stage2_run"], "fetched": r["stage2_fetched"],
                        "indicators": [i["code"] for i in (r["page"] or {}).get("indicators", [])],
                        "redirects": len((r["page"] or {}).get("redirect_chain", [None])) - 1 if r["page"] else 0,
                        "median_total_ms": statistics.median(times), "stage1_ms": r["stage1_ms"],
                        "pass": r["verdict"] == expected})
            print(cid, mode, r["verdict"], r["score"], r["p_url"], r["p_page"], out[-1]["indicators"])
    srv.shutdown()
    with open(RESULTS_DIR / "lab_results.json", "w") as fh:
        json.dump(out, fh, indent=2)


if __name__ == "__main__":
    main()
