from pathlib import Path

import pytest

from phishora import config
from phishora.investigator import PAGE_FEATURE_NAMES, Indicator, analyse_html, safe_fetch
from phishora.risk_engine import fuse, verdict_for

PAGES = Path(__file__).resolve().parent.parent / "demo_site" / "pages"


def codes(indicators):
    return {i.code for i in indicators}


def test_benign_page_has_no_strong_indicators():
    html = (PAGES / "library.html").read_text()
    feats, ind, forms, title = analyse_html(html, "http://www.campuslibrary.org/")
    assert set(feats) == set(PAGE_FEATURE_NAMES)
    assert feats["has_copyright"] == 1 and feats["has_social_net"] == 1 and feats["has_description"] == 1
    assert feats["has_password_field"] == 0 and feats["external_form_submit"] == 0
    assert not any(i.severity in ("high", "critical") for i in ind)
    assert title.startswith("Campus Library")


def test_brand_login_page_detected():
    html = (PAGES / "brand_login.html").read_text()
    feats, ind, forms, _ = analyse_html(html, "http://secure-paypa1-login.xyz/signin/verify.php")
    c = codes(ind)
    assert "CREDENTIALS_TO_OTHER_DOMAIN" in c
    assert "BRAND_IMPERSONATION" in c
    assert "PASSWORD_OVER_HTTP" in c
    assert "RIGHT_CLICK_DISABLED" in c
    assert feats["has_password_field"] == 1 and feats["external_form_submit"] == 1
    assert forms[0]["external"] and forms[0]["has_password"]


def test_clean_url_bad_page_detected():
    html = (PAGES / "clean_url_bad_page.html").read_text()
    _, ind, _, _ = analyse_html(html, "http://www.northwind-traders.com/account/")
    c = codes(ind)
    assert {"CREDENTIALS_TO_OTHER_DOMAIN", "HIDDEN_IFRAME", "OBFUSCATED_JS", "BRAND_IMPERSONATION"} <= c


def test_obfuscated_redirect_page():
    html = (PAGES / "obfuscated.html").read_text()
    feats, ind, _, _ = analyse_html(html, "http://account-verify-update.top/")
    c = codes(ind)
    assert {"OBFUSCATED_JS", "POPUP", "PAGE_REDIRECT"} <= c
    assert feats["num_popups"] == 1 and feats["num_url_redirects"] >= 1
    assert feats["bank_keywords"] == 1 and feats["pay_keywords"] == 1


def test_cross_domain_redirect_indicator():
    _, ind, _, _ = analyse_html("<html><title>x</title></html>", "http://b-site.com/",
                                requested_url="http://a-site.com/")
    assert "CROSS_DOMAIN_REDIRECT" in codes(ind)


def test_ssrf_protection(monkeypatch):
    monkeypatch.setattr(config, "ALLOW_PRIVATE_HOSTS", False)
    _, rep = safe_fetch("http://127.0.0.1/")
    assert not rep.fetched and "SSRF" in rep.error


def test_empty_html_is_handled():
    feats, ind, forms, title = analyse_html("", "http://example.com/")
    assert feats["line_of_code"] == 1 and forms == [] and title == ""


# ---------------------------------------------------------------- risk engine
def test_verdict_bands():
    assert verdict_for(10, 35, 65) == "Safe"
    assert verdict_for(35, 35, 65) == "Suspicious"
    assert verdict_for(64.9, 35, 65) == "Suspicious"
    assert verdict_for(65, 35, 65) == "Phishing"


def test_fuse_url_only():
    r = fuse(0.1, None, [], alpha=0.5)
    assert r.score == 10.0 and not r.stage2_run and r.verdict == "Safe"


def test_fuse_weighting_and_rules():
    r = fuse(0.4, 0.8, [Indicator("X", "high", "m", 10)], alpha=0.5)
    assert r.score == pytest.approx(70.0) and r.verdict == "Phishing" and r.rule_points == 10


def test_critical_floor_and_cap():
    r = fuse(0.05, 0.05, [Indicator("C", "critical", "m", 20)], alpha=0.5)
    assert r.score == 80.0
    many = [Indicator(str(i), "high", "m", 10) for i in range(10)]
    assert fuse(0.0, 0.0, many, alpha=0.5).rule_points == 30.0
    assert fuse(1.0, 1.0, many, alpha=0.5).score == 100.0


def test_dns_rebinding_blocked_at_connect(monkeypatch):
    """The name looks public at check time but resolves to 127.0.0.1 when connecting."""
    import socket as _socket
    from phishora import investigator
    monkeypatch.setattr(config, "ALLOW_PRIVATE_HOSTS", False)
    monkeypatch.setattr(investigator, "_host_is_public", lambda host: True)
    real = _socket.getaddrinfo
    monkeypatch.setattr(investigator.socket, "getaddrinfo",
                        lambda host, *a, **k: real("127.0.0.1", *a, **k) if host == "rebind.example" else real(host, *a, **k))
    _, rep = safe_fetch("http://rebind.example/")
    assert not rep.fetched and "SSRF" in rep.error


def test_page_reliability_gate():
    from phishora.investigator import page_reliability
    assert page_reliability(200, "Campus Library")[0]
    assert not page_reliability(403, "Forbidden")[0]
    assert not page_reliability(429, "")[0]
    assert not page_reliability(200, "Just a moment...")[0]
    assert not page_reliability(200, "One moment, please...")[0]
    assert not page_reliability(202, "")[0]
    assert page_reliability(202, "Order received")[0]
    assert page_reliability(200, "Security check - verify your account")[0]   # phishing-style titles are not excused


def test_guarded_create_connection_timeout_calling_conventions(monkeypatch):
    """Public and private modes must accept positional and keyword timeout without duplicate-arg TypeError."""
    import time as _time
    from phishora import investigator

    calls = []

    def fake_orig(address, *args, **kwargs):
        calls.append((address, args, kwargs))
        return "mock-sock"

    monkeypatch.setattr(investigator, "_original_create_connection", fake_orig)
    monkeypatch.setattr(
        investigator,
        "_resolve_addrinfo",
        lambda host, port, *_a, **_k: [(2, 1, 6, "", ("93.184.216.34", port))],
    )

    # Public mode with deadline + urllib3 positional timeout (plus socket_options kwarg)
    monkeypatch.setattr(config, "ALLOW_PRIVATE_HOSTS", False)
    investigator._deadline_state.deadline = _time.perf_counter() + 4.0
    try:
        res1 = investigator._guarded_create_connection(("example.com", 443), 8.0, socket_options=[])
        res2 = investigator._guarded_create_connection(("example.com", 443), timeout=8.0, source_address=None)
    finally:
        investigator._deadline_state.deadline = None

    assert res1 == "mock-sock" and res2 == "mock-sock"
    assert calls[0][0] == ("93.184.216.34", 443) and 0 < calls[0][1][0] <= 4.0
    assert calls[1][0] == ("93.184.216.34", 443) and 0 < calls[1][1][0] <= 4.0
    assert "timeout" not in calls[0][2] and "timeout" not in calls[1][2]

    # Private mode preserves pass-through for both positional and keyword timeout
    calls.clear()
    monkeypatch.setattr(config, "ALLOW_PRIVATE_HOSTS", True)
    assert investigator._guarded_create_connection(("127.0.0.1", 8080), 5.0) == "mock-sock"
    assert investigator._guarded_create_connection(("127.0.0.1", 8080), timeout=5.0) == "mock-sock"
    assert calls[0] == (("127.0.0.1", 8080), (5.0,), {})
    assert calls[1] == (("127.0.0.1", 8080), (5.0,), {})
