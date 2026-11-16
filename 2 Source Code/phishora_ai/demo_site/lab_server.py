"""Isolated test lab for the Stage-2 investigator.

Serves synthetic test pages chosen by the HTTP Host header so that the complete
pipeline (including redirects and cross-domain forms) can be exercised without
touching real phishing infrastructure.  The pages are inert fixtures: their
forms point to a non-existent collector and nothing is ever stored.

Usage:
    python demo_site/lab_server.py            # listens on 127.0.0.1:8080
    # then start the web app with the lab mapping (see README, "Demo lab"):
    PHISHORA_ALLOW_PRIVATE=1 PHISHORA_LAB_HOSTS="$(python demo_site/lab_server.py --env)" python webapp/app.py
"""
from __future__ import annotations

import os
from pathlib import Path

from flask import Flask, abort, redirect, request, send_from_directory

PAGES = Path(__file__).resolve().parent / "pages"
PORT = int(os.environ.get("LAB_PORT", "8080"))

# host name -> (page file, optional redirect target)
SITES = {
    "www.campuslibrary.org": ("library.html", None),
    "secure-paypa1-login.xyz": ("brand_login.html", None),
    "www.northwind-traders.com": ("clean_url_bad_page.html", None),
    "account-verify-update.top": ("obfuscated.html", None),
    "go-short.link": (None, "http://secure-paypa1-login.xyz/signin/verify.php"),
}

app = Flask(__name__)


@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve(path: str):
    host = request.host.split(":")[0].lower()
    if host not in SITES:
        abort(404)
    page, target = SITES[host]
    if target:
        return redirect(target, code=302)
    return send_from_directory(PAGES, page, mimetype="text/html")


def lab_hosts_env(port: int = PORT) -> str:
    return ",".join(f"{h}=127.0.0.1:{port}" for h in SITES)


if __name__ == "__main__":
    import sys
    if "--env" in sys.argv:
        print(lab_hosts_env())
    else:
        app.run(host="127.0.0.1", port=PORT)
