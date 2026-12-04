"""Phishora AI web application (Flask).

Run:  python webapp/app.py            -> http://127.0.0.1:5000
API:  POST /api/analyze  {"url": "...", "deep": "auto|always|never"}

Public deployment (see DEPLOYMENT.md): set PHISHORA_PUBLIC=1 and PHISHORA_SECRET_KEY.
Public mode adds per-visitor history, a per-IP rate limit and refuses the lab mode.
"""
from __future__ import annotations

import os
import secrets
import sys
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from flask import Flask, abort, jsonify, redirect, render_template, request, session, url_for

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishora import __version__, config, db  # noqa: E402
from phishora.pipeline import PhishoraAnalyzer  # noqa: E402
from phishora.url_utils import safe_parse  # noqa: E402

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024          # requests carry only a URL
PUBLIC = os.environ.get("PHISHORA_PUBLIC", "0") == "1"
if PUBLIC and not os.environ.get("PHISHORA_SECRET_KEY"):
    # every server process must sign cookies with the same key, or visitors lose their history
    raise RuntimeError("Set PHISHORA_SECRET_KEY to a long random string for a public deployment")
app.secret_key = os.environ.get("PHISHORA_SECRET_KEY") or secrets.token_hex(32)
TRUST_PROXY = os.environ.get("PHISHORA_TRUST_PROXY", "1" if PUBLIC else "0") == "1"
# Number of proxies in front of the app that each append to X-Forwarded-For (usually 1).
PROXY_HOPS = max(1, int(os.environ.get("PHISHORA_PROXY_HOPS", "1")))
RATE_LIMIT = int(os.environ.get("PHISHORA_RATE_LIMIT", "20"))   # analyses per IP per minute
# Who may embed the site in a frame. Hugging Face Spaces shows apps inside an iframe on
# huggingface.co, so set PHISHORA_FRAME_ANCESTORS=https://huggingface.co there.
FRAME_ANCESTORS = os.environ.get("PHISHORA_FRAME_ANCESTORS", "'none'")
CORS_ORIGINS: frozenset[str] = frozenset(
    o.strip().rstrip("/")
    for o in os.environ.get("PHISHORA_CORS_ORIGINS", "").split(",")
    if o.strip() and o.strip() != "*"
)
if PUBLIC:
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SECURE=True,
                      SESSION_COOKIE_SAMESITE="Lax" if FRAME_ANCESTORS == "'none'" else "None")
if PUBLIC and config.ALLOW_PRIVATE_HOSTS:
    raise RuntimeError("PHISHORA_ALLOW_PRIVATE must not be enabled on a public deployment")
_analyzer: PhishoraAnalyzer | None = None
_analyzer_lock = threading.Lock()
_hits: dict[str, deque] = defaultdict(deque)
_hits_lock = threading.Lock()


def client_ip() -> str:
    # Each trusted proxy appends the address it received the request from, so the real
    # client is PROXY_HOPS entries from the end; earlier entries are supplied by the
    # client and could be forged to dodge the rate limit.
    if TRUST_PROXY and request.headers.get("X-Forwarded-For"):
        hops = [h.strip() for h in request.headers["X-Forwarded-For"].split(",") if h.strip()]
        if hops:
            return hops[-min(PROXY_HOPS, len(hops))]
    return request.remote_addr or "?"


def rate_limited() -> bool:
    """Sliding one-minute window per client IP."""
    if not PUBLIC:
        return False
    now, ip = time.monotonic(), client_ip()
    with _hits_lock:
        if len(_hits) > 10_000:                      # forget idle clients
            for k in [k for k, v in _hits.items() if not v or now - v[-1] > 60]:
                del _hits[k]
        q = _hits[ip]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            return True
        q.append(now)
        return False


def remember(scan_id: int) -> None:
    """In public mode each visitor sees only their own scans (ids kept in a signed cookie)."""
    mine = session.get("mine", [])
    session["mine"] = (mine + [scan_id])[-50:]


def visible(scan_id: int) -> bool:
    return not PUBLIC or scan_id in session.get("mine", [])


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    if FRAME_ANCESTORS == "'none'":
        resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    # Static modules only under 'self'; 'unsafe-inline' style-src covers risk-scale bar widths only
    resp.headers.setdefault("Content-Security-Policy",
                            "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; "
                            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
                            f"font-src https://fonts.gstatic.com; img-src 'self' data:; frame-ancestors {FRAME_ANCESTORS}")
    if request.path in ("/api/analyze", "/health") and CORS_ORIGINS:
        origin = (request.headers.get("Origin") or "").strip().rstrip("/")
        if origin in CORS_ORIGINS:
            resp.headers["Access-Control-Allow-Origin"] = origin
            resp.headers["Access-Control-Allow-Methods"] = "GET, OPTIONS" if request.path == "/health" else "POST, OPTIONS"
            resp.headers["Access-Control-Allow-Headers"] = "Content-Type, Accept"
            resp.headers["Access-Control-Max-Age"] = "600"
            resp.headers.add("Vary", "Origin")
    return resp


def analyzer() -> PhishoraAnalyzer:
    global _analyzer
    if _analyzer is None:
        with _analyzer_lock:
            if _analyzer is None:
                _analyzer = PhishoraAnalyzer()
    return _analyzer


def url_parts(url: str) -> list[tuple[str, str]]:
    """Split a URL into labelled segments for the 'where does this link go' view."""
    p = safe_parse(url)
    if not p:
        return [("other", url)]
    parts = [("scheme", p.scheme + "://")]
    if p.subdomain:
        parts.append(("subdomain", p.subdomain + "."))
    if p.is_ip:
        parts.append(("domain", p.host))
    else:
        parts.append(("domain", p.domain + ("." + p.suffix if p.suffix else "")))
    if p.port and p.port not in (80, 443):
        parts.append(("port", f":{p.port}"))
    parts.append(("path", p.path))
    if p.query:
        parts.append(("query", "?" + p.query))
    return parts


def _history_context() -> tuple[list[dict], dict]:
    """Return scan history and summary counts respecting public visitor isolation."""
    if PUBLIC:
        ids = set(session.get("mine", []))
        scans = [s for s in db.recent(500) if s["id"] in ids]
        stats: dict[str, int] = {}
        for s in scans:
            stats[s["verdict"]] = stats.get(s["verdict"], 0) + 1
        return scans, stats
    return db.recent(100), db.stats()


@app.context_processor
def inject_globals():
    return {
        "version": __version__,
        "safe_upper": config.get("SAFE_UPPER"),
        "phish_lower": config.get("PHISHING_LOWER"),
        "tau": config.get("ESCALATION_THRESHOLD"),
        "alpha": config.get("URL_WEIGHT"),
        "public": PUBLIC,
    }


@app.route("/", methods=["GET", "POST"])
def index():
    result, error, raw = None, None, ""
    if request.method == "POST":
        raw = request.form.get("url", "")
        deep = request.form.get("deep", "auto")
        if rate_limited():
            scans, stats = _history_context()
            return render_template("index.html", result=None, raw=raw, parts=None,
                                   scans=scans, stats=stats,
                                   error=f"Too many checks from your network. Wait a minute and try again (limit {RATE_LIMIT} per minute)."), 429
        result = analyzer().analyze(raw, deep=deep if deep in ("auto", "always", "never") else "auto")
        if not result["ok"]:
            error, result = result["error"], None
        else:
            result["id"] = db.save_scan(result)
            remember(result["id"])
    scans, stats = _history_context()
    return render_template("index.html", result=result, error=error, raw=raw,
                           scans=scans, stats=stats,
                           parts=url_parts(result["url"]) if result else None)


@app.route("/scan/<int:scan_id>")
def scan(scan_id: int):
    result = db.get_scan(scan_id) if visible(scan_id) else None
    if result is None:
        return redirect(url_for("history"))
    result["id"] = scan_id
    scans, stats = _history_context()
    return render_template("index.html", result=result, error=None, raw=result["input"],
                           scans=scans, stats=stats,
                           parts=url_parts(result["url"]))


@app.route("/history")
def history():
    scans, stats = _history_context()
    return render_template("history.html", scans=scans, stats=stats)


@app.route("/about")
def about():
    return render_template("about.html", tau=config.get("ESCALATION_THRESHOLD"), alpha=config.get("URL_WEIGHT"))


@app.route("/api/analyze", methods=["POST", "OPTIONS"])
def api_analyze():
    if request.method == "OPTIONS":
        return ("", 204)
    if rate_limited():
        return jsonify({"ok": False, "error": f"Rate limit exceeded ({RATE_LIMIT} per minute)"}), 429
    if request.is_json:
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"ok": False, "error": "Request body must be a valid JSON object"}), 400
        raw = payload.get("url")
        if raw is None or not isinstance(raw, str):
            return jsonify({"ok": False, "error": "Field 'url' is required and must be a string"}), 400
        deep = payload.get("deep", "auto")
        if deep is not None and not isinstance(deep, str):
            return jsonify({"ok": False, "error": "Field 'deep' must be a string"}), 400
    elif request.form:
        raw = request.form.get("url", "")
        deep = request.form.get("deep", "auto")
    else:
        return jsonify({"ok": False, "error": "Request body must be a valid JSON object"}), 400

    result = analyzer().analyze(raw, deep=deep if deep in ("auto", "always", "never") else "auto")
    if not result["ok"]:
        return jsonify(result), 400
    result["id"] = db.save_scan(result)
    return jsonify(result)


@app.get("/api/history")
def api_history():
    if PUBLIC:
        abort(404)
    try:
        limit = min(max(int(request.args.get("limit", 50)), 1), 500)
    except ValueError:
        limit = 50
    return jsonify(db.recent(limit))


@app.route("/health", methods=["GET", "OPTIONS"])
def health():
    if request.method == "OPTIONS":
        return ("", 204)
    return {"status": "ok", "version": __version__}


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host=os.environ.get("HOST", "127.0.0.1"), port=port, debug=False)
