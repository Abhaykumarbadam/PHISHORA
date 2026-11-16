"""Stage-1 feature engineering: lexical and structural URL features.

Every feature is computed from the URL string alone (no network access), so the
first stage is fast (well under a millisecond per URL) and safe.  Length and
count features are measured on the *core* of the URL (host without a leading
``www.`` + path + query) so that the scheme and the ``www`` prefix are
represented only by the explicit ``is_https`` / ``has_www`` features.  This
lets the ablation study in Chapter 7 switch those two features off cleanly.
"""
from __future__ import annotations

import re
from typing import Iterable

import numpy as np
import pandas as pd

from .brand import analyse_url_brands
from .url_utils import ParsedURL, parse_url, shannon_entropy, InvalidURLError

SUSPICIOUS_TLDS = frozenset("""
tk ml ga cf gq xyz top club online site icu buzz shop cn ru work info click link
rest fit monster cyou sbs cfd bond support ws cc pw zip mov live store vip win
bid loan date racing review stream download country kim men party science trade
cam quest lol mom beauty hair skin makeup autos boats yachts
""".split())

SHORTENERS = frozenset("""
bit.ly bitly.com tinyurl.com goo.gl t.co ow.ly is.gd buff.ly cutt.ly rebrand.ly
shorturl.at tiny.cc rb.gy s.id t.ly v.gd qrco.de lnkd.in surl.li shorte.st adf.ly
bl.ink soo.gd short.io tr.im x.co clck.ru u.to
""".split())

SUSPICIOUS_KEYWORDS = (
    "login", "log-in", "logon", "signin", "sign-in", "verify", "verification",
    "account", "update", "secure", "security", "confirm", "banking", "password",
    "webscr", "ebayisapi", "wallet", "recover", "unlock", "suspend", "billing",
    "invoice", "payment", "authenticate", "auth", "alert", "validation", "kyc",
    "otp", "refund", "reward", "bonus", "gift", "claim", "lucky", "free",
    "credential", "session", "token", "restore", "limited", "access",
)

SUSPICIOUS_EXTENSIONS = (".php", ".asp", ".aspx", ".exe", ".zip", ".apk", ".scr", ".js", ".cgi", ".bin")

# (name, description) - the description table is reproduced in the thesis.
FEATURES: list[tuple[str, str]] = [
    ("url_length", "Characters in host (without www) + path + query"),
    ("host_length", "Characters in the host name (without www.)"),
    ("path_length", "Characters in the path"),
    ("query_length", "Characters in the query string"),
    ("domain_label_length", "Characters in the registrable domain label"),
    ("tld_length", "Characters in the public suffix"),
    ("num_dots_host", "Number of '.' in the host (without www.)"),
    ("num_subdomains", "Number of sub-domain labels (excluding www)"),
    ("num_hyphens_host", "Number of '-' in the host"),
    ("num_hyphens_path", "Number of '-' in path + query"),
    ("num_slashes", "Number of '/' in the path"),
    ("path_depth", "Number of non-empty path segments"),
    ("num_query_params", "Number of key=value parameters"),
    ("num_at", "Number of '@' symbols"),
    ("num_equals", "Number of '=' symbols"),
    ("num_ampersand", "Number of '&' symbols"),
    ("num_percent", "Number of '%' (URL-encoded characters)"),
    ("num_underscore", "Number of '_' symbols"),
    ("num_tilde", "Number of '~' symbols"),
    ("num_digits_host", "Digits in the host"),
    ("num_digits_path", "Digits in path + query"),
    ("digit_ratio", "Digits / length of URL core"),
    ("letter_ratio", "Letters / length of URL core"),
    ("special_char_ratio", "Non-alphanumeric characters / length of URL core"),
    ("host_entropy", "Shannon entropy of the host (bits/char)"),
    ("url_entropy", "Shannon entropy of the URL core (bits/char)"),
    ("longest_token", "Length of the longest token"),
    ("avg_token_length", "Average token length"),
    ("max_consonant_run", "Longest run of consecutive consonants in the domain label"),
    ("has_ip", "Host is an IPv4/IPv6 (or encoded) address"),
    ("has_port", "An explicit non-default port is present"),
    ("is_https", "Scheme is HTTPS"),
    ("has_www", "Host begins with 'www.'"),
    ("suspicious_tld", "Public suffix is frequently abused for phishing"),
    ("is_shortener", "Host is a known URL-shortening service"),
    ("has_punycode", "Host contains an IDN/punycode label (xn--)"),
    ("suspicious_keywords", "Count of phishing-related keywords"),
    ("brand_impersonation", "Brand names used in a URL not owned by that brand"),
    ("brand_lookalike", "Domain label is a look-alike of a protected brand"),
    ("double_slash_path", "'//' appears inside the path (open redirect)"),
    ("suspicious_extension", "Path ends in .php/.asp/.exe/.zip/... "),
    ("email_in_url", "An e-mail address or email= parameter in the URL"),
]
FEATURE_NAMES: list[str] = [f for f, _ in FEATURES]

# Feature set used by the deployed model (see the ablation in Chapter 6):
# the scheme and the 'www.' prefix are excluded because the public datasets
# encode them in a way that lets a model learn a data-collection shortcut.
SHORTCUT_FEATURES = ("is_https", "has_www")
DEPLOY_FEATURE_NAMES: list[str] = [f for f in FEATURE_NAMES if f not in SHORTCUT_FEATURES]

_TOKEN_RE = re.compile(r"[^a-zA-Z0-9]+")
_CONS_RE = re.compile(r"[bcdfghjklmnpqrstvwxz]+")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")


def _features_from_parsed(p: ParsedURL) -> dict[str, float]:
    host = p.host
    has_www = host.startswith("www.")
    host_core = host[4:] if has_www else host
    pq = p.path + (("?" + p.query) if p.query else "")
    core = host_core + pq
    n = max(len(core), 1)
    tokens = [t for t in _TOKEN_RE.split(core) if t]
    sub_labels = [s for s in p.subdomain.split(".") if s and s != "www"] if p.subdomain else []
    path_segments = [s for s in p.path.split("/") if s]
    low_core = core.lower()
    brand = analyse_url_brands(p.subdomain, p.domain, pq, p.registered_domain) if not p.is_ip else None
    cons_runs = _CONS_RE.findall(p.domain.lower()) if not p.is_ip else []
    tld_last = p.suffix.split(".")[-1] if p.suffix else ""

    return {
        "url_length": len(core),
        "host_length": len(host_core),
        "path_length": len(p.path),
        "query_length": len(p.query),
        "domain_label_length": len(p.domain),
        "tld_length": len(p.suffix),
        "num_dots_host": host_core.count("."),
        "num_subdomains": len(sub_labels),
        "num_hyphens_host": host.count("-"),
        "num_hyphens_path": pq.count("-"),
        "num_slashes": p.path.count("/"),
        "path_depth": len(path_segments),
        "num_query_params": len([q for q in p.query.split("&") if "=" in q]) if p.query else 0,
        "num_at": p.url.count("@"),
        "num_equals": pq.count("="),
        "num_ampersand": pq.count("&"),
        "num_percent": pq.count("%"),
        "num_underscore": core.count("_"),
        "num_tilde": core.count("~"),
        "num_digits_host": sum(c.isdigit() for c in host_core),
        "num_digits_path": sum(c.isdigit() for c in pq),
        "digit_ratio": sum(c.isdigit() for c in core) / n,
        "letter_ratio": sum(c.isalpha() for c in core) / n,
        "special_char_ratio": sum(not c.isalnum() for c in core) / n,
        "host_entropy": shannon_entropy(host_core),
        "url_entropy": shannon_entropy(core),
        "longest_token": max((len(t) for t in tokens), default=0),
        "avg_token_length": (sum(len(t) for t in tokens) / len(tokens)) if tokens else 0.0,
        "max_consonant_run": max((len(r) for r in cons_runs), default=0),
        "has_ip": int(p.is_ip),
        "has_port": int(p.port is not None and p.port not in (80, 443)),
        "is_https": int(p.scheme == "https"),
        "has_www": int(has_www),
        "suspicious_tld": int(tld_last in SUSPICIOUS_TLDS),
        "is_shortener": int(p.registered_domain in SHORTENERS or host in SHORTENERS),
        "has_punycode": int("xn--" in host),
        "suspicious_keywords": sum(low_core.count(k) for k in SUSPICIOUS_KEYWORDS),
        "brand_impersonation": len(brand.impersonated) if brand else 0,
        "brand_lookalike": int(bool(brand and brand.lookalike_of)),
        "double_slash_path": int("//" in p.path),
        "suspicious_extension": int(p.path.lower().endswith(SUSPICIOUS_EXTENSIONS)),
        "email_in_url": int(bool(_EMAIL_RE.search(pq)) or "email=" in pq.lower()),
    }


def extract_features(url: str) -> dict[str, float]:
    """Extract the Stage-1 feature vector of a single URL (raises InvalidURLError)."""
    return _features_from_parsed(parse_url(url))


def extract_batch(urls: Iterable[str]) -> tuple[pd.DataFrame, np.ndarray]:
    """Vectorise many URLs.  Returns (feature frame, boolean mask of valid rows)."""
    rows, ok = [], []
    for u in urls:
        try:
            rows.append(extract_features(u))
            ok.append(True)
        except (InvalidURLError, ValueError, UnicodeError):
            ok.append(False)
    return pd.DataFrame(rows, columns=FEATURE_NAMES), np.array(ok, dtype=bool)
