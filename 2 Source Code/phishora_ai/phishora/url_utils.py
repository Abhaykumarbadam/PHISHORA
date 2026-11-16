"""URL validation, normalisation and domain parsing utilities.

The registered-domain logic implements the Public Suffix List algorithm
(https://publicsuffix.org/list/) with no third-party dependency, so that
``paypal.com.secure-login.co.uk`` is correctly split into
subdomain = ``paypal.com.secure-login``, domain = ``co.uk``'s child, etc.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import urlsplit, urlunsplit

from .config import PSL_PATH

_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")


class InvalidURLError(ValueError):
    """Raised when user input cannot be interpreted as an http(s) URL."""


@dataclass(frozen=True)
class ParsedURL:
    url: str            # normalised URL
    scheme: str
    host: str           # lower-case host name without port
    port: int | None
    path: str
    query: str
    fragment: str
    subdomain: str      # e.g. "login.secure"
    domain: str         # registrable label, e.g. "paypal"
    suffix: str         # public suffix, e.g. "co.uk"
    is_ip: bool

    @property
    def registered_domain(self) -> str:
        if self.is_ip:
            return self.host
        return f"{self.domain}.{self.suffix}" if self.suffix else self.domain


# --------------------------------------------------------------------------
# Public Suffix List
# --------------------------------------------------------------------------
@lru_cache(maxsize=1)
def _load_psl() -> tuple[frozenset, frozenset, frozenset]:
    rules, wildcards, exceptions = set(), set(), set()
    try:
        with open(PSL_PATH, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("//"):
                    continue
                rule = line.split()[0].lower()
                try:
                    rule = rule.encode("idna").decode("ascii") if not rule.isascii() else rule
                except UnicodeError:
                    pass
                if rule.startswith("!"):
                    exceptions.add(rule[1:])
                elif rule.startswith("*."):
                    wildcards.add(rule[2:])
                else:
                    rules.add(rule)
    except FileNotFoundError:  # pragma: no cover - fallback keeps the system usable
        rules.update({"com", "org", "net", "in", "co.in", "co.uk", "edu", "gov"})
    return frozenset(rules), frozenset(wildcards), frozenset(exceptions)


@lru_cache(maxsize=200_000)
def split_host(host: str) -> tuple[str, str, str]:
    """Split a host into (subdomain, domain, public_suffix)."""
    host = host.strip(".").lower()
    if not host:
        return "", "", ""
    labels = host.split(".")
    rules, wildcards, exceptions = _load_psl()
    suffix_len = 1  # default rule "*"
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in exceptions:
            suffix_len = len(labels) - i - 1
            break
        if candidate in rules:
            suffix_len = len(labels) - i
            break
        parent = ".".join(labels[i + 1:])
        if parent and parent in wildcards:
            suffix_len = len(labels) - i
            break
    if suffix_len >= len(labels):
        return "", labels[0] if len(labels) == 1 else "", host
    suffix = ".".join(labels[len(labels) - suffix_len:])
    domain = labels[len(labels) - suffix_len - 1]
    sub = ".".join(labels[: len(labels) - suffix_len - 1])
    return sub, domain, suffix


def is_ip_address(host: str) -> bool:
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # hexadecimal / decimal encoded IPv4 such as 0x7f000001 or 3232235777
    if re.fullmatch(r"0x[0-9a-fA-F]{8}", host) or re.fullmatch(r"\d{8,10}", host):
        return True
    return False


# --------------------------------------------------------------------------
# Validation and normalisation
# --------------------------------------------------------------------------
def normalize_url(raw: str) -> str:
    """Validate user input and return a canonical http(s) URL.

    * strips whitespace and surrounding quotes,
    * adds ``http://`` when no scheme is supplied,
    * lower-cases scheme and host, removes default ports and the fragment.
    """
    if raw is None:
        raise InvalidURLError("No URL supplied")
    url = str(raw).strip().strip("'\"<>").strip()
    if not url:
        raise InvalidURLError("Empty URL")
    if len(url) > 4096:
        raise InvalidURLError("URL is longer than 4096 characters")
    if any(ch in url for ch in (" ", "\t", "\n", "\r")):
        url = url.replace(" ", "%20").replace("\t", "").replace("\n", "").replace("\r", "")
    if not _SCHEME_RE.match(url):
        url = "http://" + url.lstrip("/")
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise InvalidURLError(f"Unsupported scheme '{scheme}': only http and https are analysed")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host or ("." not in host and not is_ip_address(host) and host != "localhost"):
        raise InvalidURLError("URL does not contain a valid host name")
    if not re.fullmatch(r"[a-z0-9.\-_\[\]:]+", host):
        try:  # internationalised domain name -> punycode
            host = host.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise InvalidURLError("Host name contains invalid characters") from exc
    try:
        port = parts.port
    except ValueError as exc:
        raise InvalidURLError("Invalid port number") from exc
    netloc = host
    if ":" in host and not host.startswith("["):
        netloc = f"[{host}]"
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{netloc}:{port}"
    if parts.username or parts.password:
        userinfo = parts.username or ""
        if parts.password:
            userinfo += ":" + parts.password
        netloc = f"{userinfo}@{netloc}"
    path = parts.path or "/"
    return urlunsplit((scheme, netloc, path, parts.query, ""))


def parse_url(raw: str, normalise: bool = True) -> ParsedURL:
    url = normalize_url(raw) if normalise else raw
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    ip = is_ip_address(host)
    sub, dom, suf = ("", host, "") if ip else split_host(host)
    return ParsedURL(url=url, scheme=parts.scheme.lower(), host=host, port=port,
                     path=parts.path or "/", query=parts.query, fragment=parts.fragment,
                     subdomain=sub, domain=dom, suffix=suf, is_ip=ip)


def safe_parse(raw: str) -> ParsedURL | None:
    try:
        return parse_url(raw)
    except InvalidURLError:
        return None


def registered_domain(url_or_host: str) -> str:
    """Registered domain of a URL or bare host (empty string if unparsable)."""
    text = url_or_host
    if "://" not in text:
        text = "http://" + text
    p = safe_parse(text)
    return p.registered_domain if p else ""


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())
