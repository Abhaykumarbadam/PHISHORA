"""Stage 2 - controlled, passive website investigation.

Safety rules enforced by this module (see Section 4.7 of the thesis):

* Only ``GET`` requests are issued - forms are *parsed*, never submitted, and
  no credentials or personal data are ever sent.
* JavaScript is never executed; scripts are only scanned as text.
* Redirects are followed manually (at most ``MAX_REDIRECTS``) so that every hop
  is recorded and re-validated.
* Private, loopback, link-local and reserved addresses are refused
  (server-side request forgery protection) unless the operator explicitly
  enables the local test lab with ``PHISHORA_ALLOW_PRIVATE=1``.
* At most ``MAX_CONTENT_BYTES`` of HTML are downloaded and every request has
  a timeout.
"""
from __future__ import annotations

import difflib
import ipaddress
import math
import re
import socket
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

import warnings

import requests
import urllib3.util.connection as _u3conn
from bs4 import BeautifulSoup, XMLParsedAsHTMLWarning

warnings.filterwarnings("ignore", category=XMLParsedAsHTMLWarning)

from . import config
from .brand import brands_mentioned, is_official
from .url_utils import parse_url, registered_domain, safe_parse

# Page-evidence features.  The names on the left are used by Phishora; the
# names on the right are the equivalent columns of the PhiUSIIL dataset, which
# is used to learn the weight of each piece of evidence (Chapter 5).
PAGE_FEATURE_MAP: dict[str, str] = {
    "line_of_code": "LineOfCode",
    "largest_line_length": "LargestLineLength",
    "has_title": "HasTitle",
    "domain_title_match": "DomainTitleMatchScore",
    "has_favicon": "HasFavicon",
    "has_robots": "Robots",
    "is_responsive": "IsResponsive",
    "num_url_redirects": "NoOfURLRedirect",
    "num_self_redirects": "NoOfSelfRedirect",
    "has_description": "HasDescription",
    "num_popups": "NoOfPopup",
    "num_iframes": "NoOfiFrame",
    "external_form_submit": "HasExternalFormSubmit",
    "has_social_net": "HasSocialNet",
    "has_submit_button": "HasSubmitButton",
    "has_hidden_fields": "HasHiddenFields",
    "has_password_field": "HasPasswordField",
    "bank_keywords": "Bank",
    "pay_keywords": "Pay",
    "crypto_keywords": "Crypto",
    "has_copyright": "HasCopyrightInfo",
    "num_images": "NoOfImage",
    "num_css": "NoOfCSS",
    "num_js": "NoOfJS",
    "num_self_refs": "NoOfSelfRef",
    "num_empty_refs": "NoOfEmptyRef",
    "num_external_refs": "NoOfExternalRef",
}
PAGE_FEATURE_NAMES = list(PAGE_FEATURE_MAP)
# Features the page model actually uses.  The two line-based measures describe how the
# HTML is *formatted*, not what the page contains: modern sites ship minified HTML on a
# single line, which made legitimate pages look like phishing in the live evaluation.
FORMATTING_FEATURES = ("line_of_code", "largest_line_length")
PAGE_MODEL_FEATURES = [f for f in PAGE_FEATURE_NAMES if f not in FORMATTING_FEATURES]

# Indicators that describe the connection rather than the page content; they stay valid
# even when the content cannot be trusted (error or bot-check page).
NETWORK_INDICATORS = {"TLS_CERTIFICATE_ERROR", "LONG_REDIRECT_CHAIN", "CROSS_DOMAIN_REDIRECT"}
_CHALLENGE_TITLE = re.compile(r"^(just a moment|attention required! \| cloudflare|checking your browser|ddos-guard|"
                              r"access denied|403 forbidden|request rejected|captcha challenge|"
                              r"one moment, please|bot verification|radware captcha)", re.I)


def page_reliability(status: int | None, title: str) -> tuple[bool, str]:
    """Is the fetched HTML the site's real page?  Error responses and bot-check
    interstitials are what the *scanner* sees, not what a visitor sees."""
    if status is not None and status >= 400:
        return False, f"the site answered HTTP {status} to the scanner (it may block automated checks)"
    if title and _CHALLENGE_TITLE.search(title.strip()):
        return False, "the site showed a bot-check page instead of its content"
    if status == 202 and not (title or "").strip():
        # "202 Accepted" with an empty, untitled body is how some web-application
        # firewalls serve their JavaScript challenge
        return False, "the site answered with an empty challenge response (HTTP 202)"
    return True, ""

PAGE_FEATURE_DESCRIPTIONS = {
    "line_of_code": "Number of lines in the HTML source",
    "largest_line_length": "Length of the longest HTML line",
    "has_title": "Page has a <title>",
    "domain_title_match": "Similarity (0-100) of domain name and page title",
    "has_favicon": "Page declares a favicon",
    "has_robots": "Page has a robots meta tag / robots.txt reference",
    "is_responsive": "Page declares a responsive viewport",
    "num_url_redirects": "Redirects that leave the page (meta refresh / JS / HTTP)",
    "num_self_redirects": "Redirects back to the same site",
    "has_description": "Page has a meta description",
    "num_popups": "Number of window.open() pop-ups",
    "num_iframes": "Number of <iframe> elements",
    "external_form_submit": "A form posts data to another domain",
    "has_social_net": "Page links to social-network profiles",
    "has_submit_button": "Page contains a submit button",
    "has_hidden_fields": "Page contains hidden input fields",
    "has_password_field": "Page contains a password input",
    "bank_keywords": "Banking vocabulary present",
    "pay_keywords": "Payment vocabulary present",
    "crypto_keywords": "Crypto-currency vocabulary present",
    "has_copyright": "Copyright notice present",
    "num_images": "Number of <img> elements",
    "num_css": "Number of stylesheets",
    "num_js": "Number of scripts",
    "num_self_refs": "Links pointing to the same site",
    "num_empty_refs": "Empty or '#' links",
    "num_external_refs": "Links pointing to other sites",
}

_SOCIAL = ("facebook.com", "twitter.com", "x.com", "instagram.com", "linkedin.com",
           "youtube.com", "pinterest.com", "t.me", "wa.me")
_BANK = re.compile(r"\b(bank|banking|netbanking|ifsc|account number|debit card|credit card|atm)\b", re.I)
_PAY = re.compile(r"\b(pay|payment|upi|checkout|billing|invoice|card number|cvv|wallet)\b", re.I)
_CRYPTO = re.compile(r"\b(crypto|bitcoin|btc|ethereum|eth|wallet connect|seed phrase|metamask|airdrop)\b", re.I)
_JS_REDIRECT = re.compile(r"(window\.location(\.href)?\s*=|location\.replace\(|location\.assign\(|document\.location\s*=)", re.I)
_POPUP = re.compile(r"window\.open\s*\(", re.I)
_OBFUSCATION = re.compile(r"(eval\s*\(|unescape\s*\(|atob\s*\(|String\.fromCharCode|document\.write\s*\(\s*unescape)", re.I)
_RIGHT_CLICK = re.compile(r"(event\.button\s*==\s*2|oncontextmenu\s*=\s*[\"']?return false|contextmenu)", re.I)


class InvestigationError(RuntimeError):
    pass


@dataclass
class Indicator:
    code: str
    severity: str          # info | low | medium | high | critical
    message: str
    points: float = 0.0    # risk points added by the rule layer of the risk engine


@dataclass
class PageReport:
    requested_url: str
    final_url: str = ""
    status_code: int | None = None
    redirect_chain: list[str] = field(default_factory=list)
    title: str = ""
    fetched: bool = False
    error: str = ""
    elapsed_ms: float = 0.0
    tls_error: bool = False
    page_reliable: bool = True
    unreliable_reason: str = ""
    features: dict[str, float] = field(default_factory=dict)
    indicators: list[Indicator] = field(default_factory=list)
    forms: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["indicators"] = [i.__dict__ for i in self.indicators]
        return d


# ---------------------------------------------------------------------------
# Network layer (safe fetch)
# ---------------------------------------------------------------------------
def _ip_is_public(ip) -> bool:
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
                or ip.is_multicast or ip.is_unspecified)


_original_create_connection = _u3conn.create_connection
_deadline_state = threading.local()


def _remaining_timeout() -> float:
    dl = getattr(_deadline_state, "deadline", None)
    if dl is None:
        return float(config.FETCH_TIMEOUT)
    rem = dl - time.perf_counter()
    if rem <= 0:
        raise InvestigationError("Fetch deadline exceeded")
    return rem


def _resolve_addrinfo(host: str, port, socktype: int = 0, timeout: float | None = None):
    if timeout is not None and timeout <= 0:
        raise TimeoutError(f"DNS lookup timed out for {host}")
    if timeout is None:
        return socket.getaddrinfo(host, port, 0, socktype)
    box: dict[str, object] = {}

    def _lookup():
        try:
            box["res"] = socket.getaddrinfo(host, port, 0, socktype)
        except BaseException as exc:  # noqa: BLE001
            box["err"] = exc

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout=timeout)
    if t.is_alive():
        raise TimeoutError(f"DNS lookup timed out for {host}")
    if "err" in box:
        raise box["err"]  # type: ignore[misc]
    return box["res"]


_TIMEOUT_UNSET = object()


def _guarded_create_connection(address, timeout=_TIMEOUT_UNSET, *args, **kwargs):
    """Resolve once, refuse non-public addresses, then connect to the vetted IP.

    Checking a host name and letting the HTTP library resolve it again would leave a
    gap that DNS rebinding can exploit (first answer public, second answer 127.0.0.1).
    Connecting to the exact address that was checked closes that gap; TLS still
    verifies the certificate against the original host name.
    """
    host, port = address
    if config.ALLOW_PRIVATE_HOSTS:
        if timeout is _TIMEOUT_UNSET:
            return _original_create_connection(address, *args, **kwargs)
        return _original_create_connection(address, timeout, *args, **kwargs)
    raw_timeout = kwargs.pop("timeout", None) if timeout is _TIMEOUT_UNSET else timeout
    num_timeout = raw_timeout[0] if isinstance(raw_timeout, tuple) else raw_timeout
    if isinstance(num_timeout, bool) or not isinstance(num_timeout, (int, float)):
        num_timeout = None
    dl = getattr(_deadline_state, "deadline", None)
    dns_timeout = None if dl is None else max(0.0, dl - time.perf_counter())
    if num_timeout is not None and num_timeout > 0:
        dns_timeout = float(num_timeout) if dns_timeout is None else min(float(num_timeout), dns_timeout)
    try:
        infos = _resolve_addrinfo(host, port, socket.SOCK_STREAM, timeout=dns_timeout)
    except (socket.gaierror, TimeoutError) as exc:
        raise OSError(f"DNS lookup failed for {host}") from exc
    for info in infos:
        if not _ip_is_public(ipaddress.ip_address(info[4][0])):
            raise OSError("Refusing to connect to a private/loopback address (SSRF protection)")
    if dl is not None:
        rem = dl - time.perf_counter()
        if rem <= 0:
            raise TimeoutError("Fetch deadline exceeded")
        effective_timeout = min(float(num_timeout), rem) if (num_timeout is not None and num_timeout > 0) else rem
        return _original_create_connection((infos[0][4][0], port), effective_timeout, *args, **kwargs)
    if timeout is _TIMEOUT_UNSET:
        return _original_create_connection((infos[0][4][0], port), *args, **kwargs)
    return _original_create_connection((infos[0][4][0], port), timeout, *args, **kwargs)


_u3conn.create_connection = _guarded_create_connection


def _html_charset(ctype: str, raw: bytes) -> str:
    m = re.search(r"charset=([\w-]+)", ctype or "", re.I)
    if m:
        return m.group(1)
    m = re.search(rb"<meta[^>]+charset=[\"']?([\w-]+)", raw[:4096], re.I)
    return m.group(1).decode("ascii", "ignore") if m else "utf-8"


def _host_is_public(host: str) -> bool:
    dl = getattr(_deadline_state, "deadline", None)
    dns_timeout = None if dl is None else max(0.0, dl - time.perf_counter())
    try:
        infos = _resolve_addrinfo(host, None, 0, timeout=dns_timeout)
    except TimeoutError as exc:
        raise InvestigationError("Fetch deadline exceeded") from exc
    except socket.gaierror as exc:
        raise InvestigationError(f"DNS lookup failed for {host}") from exc
    for info in infos:
        if not _ip_is_public(ipaddress.ip_address(info[4][0])):
            return False
    return True


def _check_target(url: str) -> None:
    p = parse_url(url)
    if p.host in config.LAB_HOST_MAP:
        if not config.ALLOW_PRIVATE_HOSTS:
            raise InvestigationError("Lab host mapping requires PHISHORA_ALLOW_PRIVATE=1")
        return
    if not config.ALLOW_PRIVATE_HOSTS and not _host_is_public(p.host):
        raise InvestigationError("Refusing to fetch a private/loopback address (SSRF protection)")


def _lab_route(url: str, headers: dict) -> tuple[str, dict]:
    """Send a lab host name to its mapped local address, keeping the Host header."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    if host not in config.LAB_HOST_MAP:
        return url, headers
    netloc = config.LAB_HOST_MAP[host]
    return parts._replace(scheme="http", netloc=netloc).geturl(), {**headers, "Host": host}


def safe_fetch(url: str, session: requests.Session | None = None) -> tuple[str, PageReport]:
    """Fetch *url* passively and return (html, report-with-fetch-metadata)."""
    report = PageReport(requested_url=url)
    sess = session or requests.Session()
    sess.trust_env = False          # never route scans through environment proxies
    headers = {"User-Agent": config.USER_AGENT, "Accept": "text/html,application/xhtml+xml"}
    current = url
    t0 = time.perf_counter()
    deadline = t0 + float(config.FETCH_TIMEOUT)
    prev_deadline = getattr(_deadline_state, "deadline", None)
    _deadline_state.deadline = deadline
    try:
        for _ in range(config.MAX_REDIRECTS + 1):
            _remaining_timeout()
            _check_target(current)
            report.redirect_chain.append(current)
            target, hdrs = _lab_route(current, headers)
            try:
                resp = sess.get(target, headers=hdrs, timeout=_remaining_timeout(),
                                allow_redirects=False, stream=True)
            except requests.exceptions.SSLError:
                report.tls_error = True
                resp = sess.get(target, headers=hdrs, timeout=_remaining_timeout(),
                                allow_redirects=False, stream=True, verify=False)
            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "")
                resp.close()
                if not loc:
                    break
                current = urljoin(current, loc)
                continue
            report.status_code = resp.status_code
            ctype = resp.headers.get("Content-Type", "")
            if ctype and "html" not in ctype.lower() and "text" not in ctype.lower():
                resp.close()
                raise InvestigationError(f"Content-Type '{ctype}' is not HTML")
            chunks, size = [], 0
            for chunk in resp.iter_content(chunk_size=65536):
                if time.perf_counter() >= deadline:
                    resp.close()
                    raise InvestigationError("Fetch deadline exceeded")
                chunks.append(chunk)
                size += len(chunk)
                if size >= config.MAX_CONTENT_BYTES:
                    break
            resp.close()
            raw = b"".join(chunks)
            try:
                html = raw.decode(_html_charset(ctype, raw), errors="replace")
            except LookupError:
                html = raw.decode("utf-8", errors="replace")
            report.final_url = current
            report.fetched = True
            report.elapsed_ms = (time.perf_counter() - t0) * 1000
            return html, report
        raise InvestigationError("Too many redirects")
    except (requests.RequestException, InvestigationError, ValueError) as exc:
        report.error = str(exc)[:300]
        report.final_url = current
        report.elapsed_ms = (time.perf_counter() - t0) * 1000
        return "", report
    finally:
        _deadline_state.deadline = prev_deadline


# ---------------------------------------------------------------------------
# HTML analysis (pure function - unit-testable without network access)
# ---------------------------------------------------------------------------
def _title_match(domain_label: str, title: str) -> float:
    if not title or not domain_label:
        return 0.0
    label = domain_label.lower()
    words = [w for w in re.split(r"[^a-z0-9]+", title.lower()) if w]
    if not words:
        return 0.0
    joined = "".join(words)
    if label in joined:
        return 100.0
    best = max(difflib.SequenceMatcher(None, label, w).ratio() for w in words)
    return round(100.0 * best, 2)


def analyse_html(html: str, page_url: str, requested_url: str | None = None) -> tuple[dict, list[Indicator], list[dict], str]:
    """Extract page features + rule indicators from HTML.

    Returns (features, indicators, forms, title).
    """
    p = parse_url(page_url)
    site = p.registered_domain
    soup = BeautifulSoup(html, "lxml") if html else BeautifulSoup("", "lxml")
    lines = html.splitlines() or [""]
    text = soup.get_text(" ", strip=True)[:200_000]
    title = (soup.title.string or "").strip() if soup.title and soup.title.string else ""
    scripts = soup.find_all("script")
    script_text = "\n".join(s.get_text() for s in scripts)

    # ----- links ---------------------------------------------------------------
    self_refs = ext_refs = empty_refs = 0
    for a in soup.find_all("a"):
        href = (a.get("href") or "").strip()
        if not href or href.startswith("#") or href.lower().startswith("javascript:"):
            empty_refs += 1
            continue
        target = urljoin(page_url, href)
        rd = registered_domain(target) if target.startswith("http") else site
        if rd == site or not rd:
            self_refs += 1
        else:
            ext_refs += 1

    # ----- forms ---------------------------------------------------------------
    forms, ext_submit, pwd_external, insecure_pwd = [], 0, False, False
    pwd_fields = soup.find_all("input", attrs={"type": re.compile("^password$", re.I)})
    for f in soup.find_all("form"):
        action = (f.get("action") or "").strip()
        target = urljoin(page_url, action) if action else page_url
        has_pwd = bool(f.find("input", attrs={"type": re.compile("^password$", re.I)}))
        t_rd = registered_domain(target) if target.lower().startswith("http") else site
        external = bool(t_rd) and t_rd != site
        if action.lower().startswith("mailto:"):
            external = True
        if external:
            ext_submit = 1
            pwd_external = pwd_external or has_pwd
        if has_pwd and target.lower().startswith("http://"):
            insecure_pwd = True
        forms.append({"action": target[:200], "method": (f.get("method") or "get").lower(),
                      "has_password": has_pwd, "external": external})
    hidden = soup.find_all("input", attrs={"type": re.compile("^hidden$", re.I)})
    submit = soup.find_all(["button"]) + soup.find_all("input", attrs={"type": re.compile("^(submit|image)$", re.I)})

    # ----- redirects -----------------------------------------------------------
    url_redirects = self_redirects = 0
    for m in soup.find_all("meta", attrs={"http-equiv": re.compile("refresh", re.I)}):
        content = m.get("content", "")
        mt = re.search(r"url\s*=\s*['\"]?([^'\";]+)", content, re.I)
        if mt:
            tgt = urljoin(page_url, mt.group(1).strip())
            if registered_domain(tgt) == site:
                self_redirects += 1
            else:
                url_redirects += 1
    js_redirects = len(_JS_REDIRECT.findall(script_text))
    url_redirects += js_redirects

    iframes = soup.find_all(["iframe", "frame"])
    hidden_iframes = sum(1 for fr in iframes if fr.get("width") in ("0", "1") or fr.get("height") in ("0", "1")
                         or "display:none" in (fr.get("style") or "").replace(" ", "").lower())
    icons = soup.find_all("link", rel=lambda v: v and any("icon" in r.lower() for r in (v if isinstance(v, list) else [v])))
    low_html = html.lower()

    features = {
        "line_of_code": len(lines),
        "largest_line_length": max(len(line) for line in lines),
        "has_title": int(bool(title)),
        "domain_title_match": _title_match(p.domain, title),
        "has_favicon": int(bool(icons)),
        "has_robots": int(bool(soup.find("meta", attrs={"name": re.compile("^robots$", re.I)})) or "robots.txt" in low_html),
        "is_responsive": int(bool(soup.find("meta", attrs={"name": re.compile("^viewport$", re.I)}))),
        "num_url_redirects": url_redirects,
        "num_self_redirects": self_redirects,
        "has_description": int(bool(soup.find("meta", attrs={"name": re.compile("^description$", re.I)}))),
        "num_popups": len(_POPUP.findall(script_text)),
        "num_iframes": len(iframes),
        "external_form_submit": ext_submit,
        "has_social_net": int(any(s in low_html for s in _SOCIAL)),
        "has_submit_button": int(bool(submit)),
        "has_hidden_fields": int(bool(hidden)),
        "has_password_field": int(bool(pwd_fields)),
        "bank_keywords": int(bool(_BANK.search(text))),
        "pay_keywords": int(bool(_PAY.search(text))),
        "crypto_keywords": int(bool(_CRYPTO.search(text))),
        "has_copyright": int("©" in html or "&copy;" in low_html or "copyright" in low_html),
        "num_images": len(soup.find_all("img")),
        "num_css": len(soup.find_all("link", rel=lambda v: v and "stylesheet" in (v if isinstance(v, list) else [v]))) + len(soup.find_all("style")),
        "num_js": len(scripts),
        "num_self_refs": self_refs,
        "num_empty_refs": empty_refs,
        "num_external_refs": ext_refs,
    }

    # ----- rule indicators (human-readable evidence) ----------------------------
    ind: list[Indicator] = []
    if pwd_fields:
        ind.append(Indicator("PASSWORD_FORM", "medium", "The page asks for a password.", 4))
    if pwd_external:
        ind.append(Indicator("CREDENTIALS_TO_OTHER_DOMAIN", "critical",
                             "A login form sends the password to a different domain.", 20))
    elif ext_submit:
        ind.append(Indicator("EXTERNAL_FORM_ACTION", "high", "A form submits data to a different domain.", 10))
    if insecure_pwd:
        ind.append(Indicator("PASSWORD_OVER_HTTP", "high", "A password would be sent over unencrypted HTTP.", 10))
    if hidden_iframes:
        ind.append(Indicator("HIDDEN_IFRAME", "high", f"{hidden_iframes} invisible iframe(s) found.", 8))
    elif iframes:
        ind.append(Indicator("IFRAME", "low", f"{len(iframes)} iframe(s) embedded in the page.", 1))
    if url_redirects:
        ind.append(Indicator("PAGE_REDIRECT", "medium", f"The page redirects visitors elsewhere ({url_redirects} redirect instruction(s)).", 4))
    if _OBFUSCATION.search(script_text):
        ind.append(Indicator("OBFUSCATED_JS", "medium", "Scripts use obfuscation functions (eval/unescape/atob).", 5))
    if _RIGHT_CLICK.search(html):
        ind.append(Indicator("RIGHT_CLICK_DISABLED", "low", "The page tries to disable right-click / inspection.", 3))
    if _POPUP.search(script_text):
        ind.append(Indicator("POPUP", "low", "The page opens pop-up windows.", 2))
    if not title:
        ind.append(Indicator("NO_TITLE", "low", "The page has no title.", 1))

    # brand impersonation on the page itself
    page_brands = brands_mentioned(f"{title} {text[:5000]}")
    title_brands = brands_mentioned(title)
    foreign = sorted(b for b in title_brands if not is_official(b, site))
    if foreign and (pwd_fields or forms):
        ind.append(Indicator("BRAND_IMPERSONATION", "critical",
                             f"The page presents itself as {', '.join(b.capitalize() for b in foreign)} but is hosted on {site}.", 20))
    elif foreign:
        ind.append(Indicator("BRAND_MENTION", "medium",
                             f"The page title mentions {', '.join(b.capitalize() for b in foreign)}, which does not own {site}.", 6))
    elif page_brands and pwd_fields and not any(is_official(b, site) for b in page_brands):
        ind.append(Indicator("BRAND_IN_LOGIN_PAGE", "high",
                             f"A login page mentions {', '.join(b.capitalize() for b in sorted(page_brands))} on an unrelated domain.", 10))

    if requested_url:
        rq = safe_parse(requested_url)
        if rq and rq.registered_domain != site:
            ind.append(Indicator("CROSS_DOMAIN_REDIRECT", "medium",
                                 f"The link redirected from {rq.registered_domain} to {site}.", 6))
    return features, ind, forms, title


def investigate(url: str, session: requests.Session | None = None) -> PageReport:
    """Run the complete Stage-2 investigation on *url*."""
    html, report = safe_fetch(url, session=session)
    if not report.fetched:
        return report
    t0 = time.perf_counter()
    feats, ind, forms, title = analyse_html(html, report.final_url, requested_url=url)
    if report.tls_error:
        ind.append(Indicator("TLS_CERTIFICATE_ERROR", "high", "The site's HTTPS certificate is invalid.", 10))
    if len(report.redirect_chain) > 3:
        ind.append(Indicator("LONG_REDIRECT_CHAIN", "medium", f"{len(report.redirect_chain) - 1} HTTP redirects before the final page.", 4))
    if report.status_code and report.status_code >= 400:
        ind.append(Indicator("HTTP_ERROR", "info", f"Server answered HTTP {report.status_code}.", 0))
    report.page_reliable, report.unreliable_reason = page_reliability(report.status_code, title)
    report.features = feats
    report.indicators = ind
    report.forms = forms
    report.title = title
    report.elapsed_ms += (time.perf_counter() - t0) * 1000
    return report


def page_vector(features: dict, names=None) -> list[float]:
    return [float(features.get(k, 0.0)) for k in (names or PAGE_MODEL_FEATURES)]


def _log1p(v: float) -> float:
    return math.log1p(max(v, 0.0))
