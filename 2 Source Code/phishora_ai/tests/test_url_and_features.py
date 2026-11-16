import pytest

from phishora.brand import analyse_url_brands, deconfuse, levenshtein
from phishora.features import DEPLOY_FEATURE_NAMES, FEATURE_NAMES, extract_features
from phishora.url_utils import InvalidURLError, normalize_url, parse_url, split_host


# ---------------------------------------------------------------- validation
@pytest.mark.parametrize("raw,expected", [
    ("example.com", "http://example.com/"),
    ("  HTTPS://WWW.Example.COM:443/Path?q=1#frag ", "https://www.example.com/Path?q=1"),
    ("http://example.com:8080/a", "http://example.com:8080/a"),
    ("'http://example.com/x'", "http://example.com/x"),
])
def test_normalize(raw, expected):
    assert normalize_url(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "ftp://example.com/file", "javascript:alert(1)", "http://", "not a url"])
def test_invalid_inputs_rejected(raw):
    with pytest.raises(InvalidURLError):
        normalize_url(raw)


def test_idn_converted_to_punycode():
    assert "xn--" in normalize_url("http://exämple.com/")


# ---------------------------------------------------------------- domain parsing
@pytest.mark.parametrize("host,expected", [
    ("www.bbc.co.uk", ("www", "bbc", "co.uk")),
    ("login.paypal.com.secure-check.xyz", ("login.paypal.com", "secure-check", "xyz")),
    ("example.com", ("", "example", "com")),
    ("a.b.example.co.in", ("a.b", "example", "co.in")),
])
def test_split_host(host, expected):
    assert split_host(host) == expected


def test_ip_detection():
    p = parse_url("http://192.168.10.5/login")
    assert p.is_ip and p.registered_domain == "192.168.10.5"


# ---------------------------------------------------------------- features
def test_feature_vector_complete():
    f = extract_features("https://www.google.com/")
    assert list(f) == FEATURE_NAMES and len(FEATURE_NAMES) == 42
    assert len(DEPLOY_FEATURE_NAMES) == 40
    assert "is_https" not in DEPLOY_FEATURE_NAMES


def test_phishing_style_url_features():
    f = extract_features("http://paypal.com.account-verify.secure-login.tk/webscr/login.php?email=a@b.com")
    assert f["brand_impersonation"] >= 1
    assert f["suspicious_tld"] == 1
    assert f["suspicious_keywords"] >= 3
    assert f["num_subdomains"] == 3
    assert f["email_in_url"] == 1
    assert f["suspicious_extension"] == 1


def test_benign_url_features():
    f = extract_features("https://www.paypal.com/in/home")
    assert f["brand_impersonation"] == 0 and f["brand_lookalike"] == 0
    assert f["has_www"] == 1 and f["is_https"] == 1 and f["num_subdomains"] == 0


def test_ip_and_port_features():
    f = extract_features("http://203.0.113.9:8080/a//b")
    assert f["has_ip"] == 1 and f["has_port"] == 1 and f["double_slash_path"] == 1


def test_shortener():
    assert extract_features("https://bit.ly/3abcd")["is_shortener"] == 1


# ---------------------------------------------------------------- brands
def test_levenshtein():
    assert levenshtein("kitten", "sitting") == 3
    assert levenshtein("paypal", "paypal") == 0


def test_lookalike_detection():
    assert deconfuse("paypa1") == "paypal"
    r = analyse_url_brands("", "rnicrosoft", "/", "rnicrosoft.com")
    assert r.lookalike_of == "microsoft"


def test_official_domain_not_flagged():
    r = analyse_url_brands("www", "amazon", "/gp/cart", "amazon.in")
    assert r.impersonated == [] and r.lookalike_of is None
