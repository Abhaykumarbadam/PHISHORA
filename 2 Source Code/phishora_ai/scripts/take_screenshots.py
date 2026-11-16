"""Capture screenshots of the web application for the report (docs/screenshots/).

Starts the lab server and the web app (with the lab mapping) in background
threads, drives Chromium with Playwright, and also saves one API response.
Requires:  pip install playwright && playwright install chromium
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "demo_site"))
sys.path.insert(0, str(ROOT / "webapp"))
import lab_server  # noqa: E402

LAB_PORT, APP_PORT = 8766, 5077
os.environ["PHISHORA_ALLOW_PRIVATE"] = "1"
os.environ["PHISHORA_LAB_HOSTS"] = lab_server.lab_hosts_env(LAB_PORT)
OUT = ROOT / "docs" / "screenshots"

from werkzeug.serving import make_server  # noqa: E402
from phishora import db  # noqa: E402

db.DB_PATH = ROOT / "docs" / "screenshots" / "demo_history.sqlite3"
import app as webapp  # noqa: E402


def serve(a, port):
    s = make_server("127.0.0.1", port, a, threaded=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    if db.DB_PATH.exists():
        db.DB_PATH.unlink()
    serve(lab_server.app, LAB_PORT)
    serve(webapp.app, APP_PORT)
    time.sleep(0.5)
    base = f"http://127.0.0.1:{APP_PORT}"
    from playwright.sync_api import sync_playwright

    cases = [
        ("ss_home", None, None),
        ("ss_safe", "https://www.wikipedia.org/", "auto"),
        ("ss_phishing_brand", "http://secure-paypa1-login.xyz/signin/verify.php", "auto"),
        ("ss_clean_url_bad_page", "http://www.northwind-traders.com/account/", "always"),
        ("ss_redirect", "http://go-short.link/x7Kp2", "auto"),
        ("ss_safe_page", "http://www.campuslibrary.org/", "always"),
        ("ss_invalid", "ftp://files.example.com/report.pdf", "auto"),
    ]
    with sync_playwright() as p:
        br = p.chromium.launch()
        pg = br.new_page(viewport={"width": 1100, "height": 1000}, device_scale_factor=1.5)
        for name, url, mode in cases:
            pg.goto(base + "/")
            if url:
                pg.fill("#url", url)
                pg.check(f"input[name=deep][value={mode}]")
                pg.click("button[type=submit]")
                pg.wait_for_load_state("networkidle")
            pg.screenshot(path=str(OUT / f"{name}.png"), full_page=False)
            print("saved", name)
        pg.set_viewport_size({"width": 1100, "height": 700})
        pg.goto(base + "/history")
        pg.screenshot(path=str(OUT / "ss_history.png"), full_page=True)
        pg.goto(base + "/about")
        pg.screenshot(path=str(OUT / "ss_about.png"), full_page=True)
        m = br.new_page(viewport={"width": 390, "height": 844}, device_scale_factor=2)
        m.goto(base + "/")
        m.fill("#url", "http://secure-paypa1-login.xyz/signin/verify.php")
        m.click("button[type=submit]")
        m.wait_for_load_state("networkidle")
        m.screenshot(path=str(OUT / "ss_mobile.png"))
        br.close()

    import requests
    for _ in range(3):  # warm-up calls so that the timings are representative
        r = requests.post(base + "/api/analyze", json={"url": "http://secure-paypa1-login.xyz/signin/verify.php", "deep": "auto"}).json()
    short = {k: r[k] for k in ("url", "verdict", "score", "p_url", "p_page", "stage2_run", "rule_points")}
    short["rule_reasons"] = r["rule_reasons"][:3]
    short["url_reasons"] = [{"feature": x["feature"], "contribution": round(x["contribution"], 3), "text": x["text"]} for x in r["url_reasons"][:2]]
    short["stage1_ms"], short["total_ms"] = r["stage1_ms"], r["total_ms"]
    with open(ROOT / "results" / "api_sample.json", "w") as fh:
        json.dump(short, fh, indent=2)
    print("saved api sample")


if __name__ == "__main__":
    main()
