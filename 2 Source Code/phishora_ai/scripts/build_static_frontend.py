"""Build clean static frontend-dist/ bundle for GitHub Pages (subpath-safe).

Renders the existing Flask/Jinja2 templates into pure static HTML, rewrites
asset and route paths to relative links (`./static/...`, `./about.html`, etc.)
so the app works identically at `/` or under `/<repo-name>/` (e.g. /PHISHORA/),
copies all static CSS/SVG/JS assets, and writes central API base configuration
into `frontend-dist/static/js/apiConfig.js`.
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

SCRIPT_PATH = Path(__file__).resolve()
APP_DIR = SCRIPT_PATH.parents[1]
REPO_ROOT = SCRIPT_PATH.parents[3]
TEMPLATES_DIR = APP_DIR / "webapp" / "templates"
STATIC_SRC_DIR = APP_DIR / "webapp" / "static"

if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

from phishora import __version__, config  # noqa: E402


class _MockRequest:
    def __init__(self, endpoint: str) -> None:
        self.endpoint = endpoint


def _url_for(endpoint: str, **kwargs) -> str:
    if endpoint == "static":
        filename = str(kwargs["filename"]).lstrip("/")
        return f"./static/{filename}"
    mapping = {
        "index": "./index.html",
        "about": "./about.html",
        "history": "./history.html",
        "scan": "./index.html",
    }
    if endpoint in mapping:
        return mapping[endpoint]
    raise ValueError(f"Unsupported static endpoint in url_for: {endpoint}")


def _inject_static_csp_meta(html: str) -> str:
    meta_tag = (
        '  <meta http-equiv="Content-Security-Policy" '
        'content="default-src \'self\'; script-src \'self\'; '
        'style-src \'self\' \'unsafe-inline\' https://fonts.googleapis.com; '
        'font-src https://fonts.gstatic.com; img-src \'self\' data:; '
        'connect-src \'self\' https: http://127.0.0.1:* http://localhost:*; '
        'object-src \'none\'; base-uri \'none\';">\n'
    )
    return html.replace("<head>\n", f"<head>\n{meta_tag}", 1)


def build_static_bundle(out_dir: Path, api_base_url: str) -> None:
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    static_dst = out_dir / "static"
    shutil.copytree(STATIC_SRC_DIR, static_dst)

    clean_api_base = api_base_url.strip().rstrip("/")
    (static_dst / "js" / "apiConfig.js").write_text(
        "/**\n"
        " * Central API Base URL Configuration (Static GitHub Pages Deployment).\n"
        " * Update this single constant to point the static frontend at your live HTTPS Render backend.\n"
        " */\n"
        f'export const PHISHORA_API_BASE_URL = "{clean_api_base}";\n',
        encoding="utf-8",
    )

    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )

    shared_ctx = {
        "url_for": _url_for,
        "version": __version__,
        "safe_upper": config.get("SAFE_UPPER"),
        "phish_lower": config.get("PHISHING_LOWER"),
        "tau": config.get("ESCALATION_THRESHOLD"),
        "alpha": config.get("URL_WEIGHT"),
        "public": True,
    }

    pages = [
        (
            "index.html",
            "index",
            {
                "result": None,
                "error": None,
                "raw": "",
                "parts": None,
                "scans": [],
                "stats": {},
            },
        ),
        ("about.html", "about", {}),
        ("history.html", "history", {"scans": [], "stats": {}}),
    ]

    for template_name, endpoint_name, extra in pages:
        tpl = env.get_template(template_name)
        rendered = tpl.render(request=_MockRequest(endpoint_name), **shared_ctx, **extra)
        rendered = _inject_static_csp_meta(rendered)
        rendered = "\n".join(line.rstrip() for line in rendered.splitlines()) + "\n"
        # Ensure form never attempts POST to static host if JS is disabled
        rendered = rendered.replace('method="post" action="./index.html"', 'method="get" action="./index.html"')
        # Verify zero root-absolute asset or page links remain (subpath safety for /<repo>/)
        bad_refs = re.findall(r'(?:src|href|action)="/(?!/)', rendered)
        if bad_refs:
            raise AssertionError(f"Found root-relative path in static {template_name}: {bad_refs}")
        (out_dir / template_name).write_text(rendered, encoding="utf-8")

    # Prevent GitHub Pages Jekyll processing so static assets resolve directly
    (out_dir / ".nojekyll").write_text("", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Build subpath-safe static frontend-dist bundle.")
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=REPO_ROOT / "frontend-dist",
        help="Destination directory for static GitHub Pages output.",
    )
    parser.add_argument(
        "--api-base-url",
        default="https://phishora-ai-backend.onrender.com",
        help="HTTPS backend base URL written to static/js/apiConfig.js.",
    )
    args = parser.parse_args()
    build_static_bundle(args.out_dir, args.api_base_url)
    print(f"Built static frontend at {args.out_dir} (API base: {args.api_base_url})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
