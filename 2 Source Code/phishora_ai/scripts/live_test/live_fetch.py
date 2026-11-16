"""Fetch a list of URLs the way the Phishora investigator does, using only the
Python standard library, and save the raw HTML for offline analysis.

Used for the live evaluation (Chapter 7): it runs on an ordinary computer with
Internet access, so the analysis machine never has to contact the sites.

Usage:  python live_fetch.py urls.txt out_folder
Safety: GET only, no cookies kept, no scripts run, redirects followed manually
(max 8), private/loopback addresses refused, at most 2 MB per page, 8 s timeout.
"""
from __future__ import annotations

import gzip
import ipaddress
import json
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

UA = "Mozilla/5.0 (X11; Linux x86_64) PhishoraAI/1.0 (+passive security scanner; no credentials submitted)"
TIMEOUT, MAX_REDIRECTS, MAX_BYTES = 8.0, 8, 2_000_000


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def public(host: str) -> bool:
    try:
        for info in socket.getaddrinfo(host, None):
            ip = ipaddress.ip_address(info[4][0])
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
                return False
        return True
    except (socket.gaierror, ValueError):
        return False


def fetch(idx_url):
    idx, url = idx_url
    rec = {"idx": idx, "requested_url": url, "chain": [], "status": None, "final_url": url,
           "tls_error": False, "error": "", "content_type": "", "bytes": 0}
    t0 = time.perf_counter()
    current = url
    try:
        for _ in range(MAX_REDIRECTS + 1):
            host = urllib.parse.urlsplit(current).hostname or ""
            if not public(host):
                raise RuntimeError("DNS failure or non-public address")
            rec["chain"].append(current)
            req = urllib.request.Request(current, headers={"User-Agent": UA, "Accept": "text/html,application/xhtml+xml"})
            ctx = ssl.create_default_context()
            opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
            try:
                try:
                    resp = opener.open(req, timeout=TIMEOUT)
                except urllib.error.URLError as e:
                    if isinstance(getattr(e, "reason", None), ssl.SSLError):
                        rec["tls_error"] = True
                        ctx = ssl._create_unverified_context()
                        opener = urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=ctx))
                        resp = opener.open(req, timeout=TIMEOUT)
                    else:
                        raise
            except urllib.error.HTTPError as e:
                resp = e
            code = resp.getcode()
            if code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "")
                resp.close()
                if not loc:
                    break
                current = urllib.parse.urljoin(current, loc)
                continue
            rec["status"] = code
            ctype = resp.headers.get("Content-Type", "") or ""
            rec["content_type"] = ctype
            if ctype and "html" not in ctype.lower() and "text" not in ctype.lower():
                resp.close()
                raise RuntimeError(f"non-HTML content type {ctype}")
            body = resp.read(MAX_BYTES)
            resp.close()
            charset = resp.headers.get_content_charset() or "utf-8"
            rec["final_url"], rec["bytes"], rec["charset"] = current, len(body), charset
            rec["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 1)
            return rec, body
        raise RuntimeError("too many redirects")
    except Exception as exc:  # noqa: BLE001 - every failure is recorded, not raised
        rec["error"] = f"{type(exc).__name__}: {exc}"[:300]
        rec["final_url"] = current
        rec["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        return rec, None


def main():
    try:  # Windows consoles may not be able to print every URL character
        sys.stdout.reconfigure(errors="replace")
    except Exception:  # noqa: BLE001
        pass
    urls = [u.strip() for u in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines() if u.strip()]
    out = Path(sys.argv[2])
    (out / "html").mkdir(parents=True, exist_ok=True)
    meta = []
    with ThreadPoolExecutor(max_workers=12) as pool:
        for rec, body in pool.map(fetch, enumerate(urls)):
            if body is not None:
                with gzip.open(out / "html" / f"{rec['idx']:05d}.html.gz", "wb") as fh:
                    fh.write(body)
            meta.append(rec)
            print(f"{rec['idx']:4d} {rec['status']} {rec['requested_url'][:70]} {rec['error'][:60]}", flush=True)
    (out / "meta.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    ok = sum(1 for m in meta if not m["error"])
    print(f"done: {ok}/{len(meta)} fetched")


if __name__ == "__main__":
    main()
