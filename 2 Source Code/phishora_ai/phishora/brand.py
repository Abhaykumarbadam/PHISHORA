"""Brand-impersonation and look-alike (typosquatting) detection.

A brand is *impersonated* when its name appears in a URL or page while the
registered domain does not belong to that brand.  A domain is a *look-alike*
when, after homoglyph normalisation, it is within a small edit distance of a
protected brand name (e.g. ``paypa1``, ``rnicrosoft``, ``arnazon``).
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# brand keyword -> official registered domains
BRANDS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.me"),
    "apple": ("apple.com", "icloud.com"),
    "icloud": ("icloud.com", "apple.com"),
    "microsoft": ("microsoft.com", "live.com", "office.com", "microsoftonline.com", "outlook.com"),
    "office365": ("office.com", "microsoft.com", "microsoftonline.com"),
    "outlook": ("outlook.com", "live.com", "microsoft.com", "office.com"),
    "onedrive": ("live.com", "microsoft.com", "onedrive.com"),
    "sharepoint": ("sharepoint.com", "microsoft.com"),
    "google": ("google.com", "google.co.in", "youtube.com", "gmail.com"),
    "gmail": ("gmail.com", "google.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amazonaws.com"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com", "meta.com"),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com", "whatsapp.net"),
    "linkedin": ("linkedin.com",),
    "twitter": ("twitter.com", "x.com"),
    "yahoo": ("yahoo.com",),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "adobe": ("adobe.com",),
    "ebay": ("ebay.com", "ebay.in"),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "bankofamerica": ("bankofamerica.com",),
    "citibank": ("citibank.com", "citi.com"),
    "hsbc": ("hsbc.com", "hsbc.co.in", "hsbc.co.uk"),
    "barclays": ("barclays.co.uk", "barclays.com"),
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "onlinesbi.com", "sbi"),
    "onlinesbi": ("onlinesbi.sbi", "onlinesbi.com", "sbi.co.in"),
    "hdfc": ("hdfcbank.com", "hdfc.com"),
    "hdfcbank": ("hdfcbank.com",),
    "icici": ("icicibank.com", "icici.com"),
    "icicibank": ("icicibank.com",),
    "axisbank": ("axisbank.com",),
    "kotak": ("kotak.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "flipkart": ("flipkart.com",),
    "irctc": ("irctc.co.in",),
    "incometax": ("incometax.gov.in",),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "usps": ("usps.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "metamask": ("metamask.io",),
    "blockchain": ("blockchain.com",),
    "att": ("att.com",),
    "verizon": ("verizon.com",),
    "walmart": ("walmart.com",),
    "spotify": ("spotify.com",),
    "telegram": ("telegram.org",),
    "github": ("github.com",),
    "wetransfer": ("wetransfer.com",),
}

# Short / ambiguous keywords are only matched as whole tokens.
_SHORT = {"att", "sbi", "dhl", "usps", "chase", "apple", "steam", "hsbc", "icici", "hdfc", "ebay"}

_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
                             "7": "t", "8": "b", "9": "g", "@": "a", "$": "s", "!": "i", "|": "l"})


def deconfuse(text: str) -> str:
    """Map common visual confusables to their ASCII look-alikes."""
    t = text.lower().translate(_HOMOGLYPHS)
    return t.replace("rn", "m").replace("vv", "w")


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def is_official(brand: str, registered_domain: str) -> bool:
    rd = registered_domain.lower()
    return any(rd == d or rd.endswith("." + d) for d in BRANDS.get(brand, ()))


def _tokens(text: str) -> list[str]:
    return [t for t in re.split(r"[^a-z0-9]+", text.lower()) if t]


def brands_mentioned(text: str) -> set[str]:
    """Brands whose keyword appears in *text* (URL part or page text)."""
    low = text.lower()
    toks = set(_tokens(low))
    found = set()
    for brand in BRANDS:
        if brand in _SHORT:
            if brand in toks:
                found.add(brand)
        elif brand in low:
            found.add(brand)
    return found


@dataclass
class BrandFinding:
    impersonated: list[str]     # brands named in URL/page but not owned by the domain
    lookalike_of: str | None    # brand that the registered label imitates
    lookalike_distance: int | None


def analyse_url_brands(subdomain: str, domain_label: str, path_and_query: str,
                       registered_domain: str) -> BrandFinding:
    """Check the parts of a URL for brand misuse."""
    mentioned = brands_mentioned(f"{subdomain} {path_and_query} {domain_label}")
    impersonated = sorted(b for b in mentioned if not is_official(b, registered_domain))

    look, dist = None, None
    label = deconfuse(domain_label)
    for brand in BRANDS:
        if len(brand) < 5 or is_official(brand, registered_domain):
            continue
        d = levenshtein(label, brand)
        threshold = 1 if len(brand) <= 6 else 2
        if 0 < d <= threshold or (label == brand and domain_label.lower() != brand):
            if dist is None or d < dist:
                look, dist = brand, d
    return BrandFinding(impersonated=impersonated, lookalike_of=look, lookalike_distance=dist)
