import httpx
import pytest

from app.config.settings import get_settings
from app.services import reputation
from app.services.email_analyzer import analyze_email
from app.services.url_scanner import scan_url
from app.utils.url_utils import parse_url


@pytest.mark.parametrize("url", [
    "https://www.google.com", "https://github.com/python/cpython", "https://www.amazon.in/orders",
    "https://en.wikipedia.org/wiki/Phishing", "https://pineapple.com", "https://docs.python.org/3/",
])
def test_ordinary_sites_are_low_risk(url):
    assert scan_url(url)["risk_level"] == "LOW"


@pytest.mark.parametrize("url", [
    "http://paypa1.com/login",
    "http://paypal.com.secure-verify.xyz/account",
    "http://192.168.4.20/banking/login",
    "http://amazon-account-update.top/signin",
    "http://www.google.com@203.0.113.9/verify",
    "http://3232235777/login",
    "http://gooogle.com/signin",
])
def test_phishing_patterns_are_high_risk(url):
    assert scan_url(url)["risk_level"] == "HIGH"


@pytest.mark.parametrize("bad", [
    "", "not a url", "localhost", "javascript:alert(1)", "ftp://example.com", "http://", "http://exa mple.com",
    "http://[::1", "http://example.com:99999",
])
def test_invalid_urls_are_rejected(bad):
    with pytest.raises(ValueError):
        parse_url(bad)


def test_password_is_removed_from_url():
    parsed = parse_url("http://user:secret@example.com/a")
    assert "secret" not in parsed.url and parsed.had_userinfo


PHISH = """Dear Customer,
Your account has been suspended due to unauthorised access. Verify your account immediately
within 24 hours or face legal action: http://paypal-secure-login.xyz/verify
"""


def test_phishing_email():
    result = analyze_email("PayPal Support <help.paypal@gmail.com>", "URGENT: account locked", PHISH)
    categories = {f["category"] for f in result["findings"]}
    assert result["risk_level"] == "HIGH"
    assert {"urgency", "threat", "credentials", "greeting", "links", "sender"} <= categories


def test_normal_email():
    result = analyze_email("Ravi <ravi@example.com>", "Lunch on Friday",
                           "Hi Asha, are you free for lunch on Friday? Menu: https://example.com/menu")
    assert result["risk_level"] == "LOW"


def test_html_link_mismatch():
    result = analyze_email("", "Statement", '<p>See <a href="http://evil-example.net/x">www.hdfcbank.com</a></p>')
    assert any("does not match" in f["message"] for f in result["findings"])
    assert result["risk_level"] != "LOW"


@pytest.fixture
def api_keys(monkeypatch):
    settings = get_settings()
    monkeypatch.setattr(settings, "virustotal_api_key", "vt-test")
    monkeypatch.setattr(settings, "safe_browsing_api_key", "sb-test")


def transport(status, body=None):
    return httpx.MockTransport(lambda request: httpx.Response(status, json=body or {}))


def test_virustotal_responses(api_keys):
    stats = {"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "suspicious": 1, "harmless": 60}}}}
    assert reputation.check_virustotal("http://a.com/", transport(200, stats))["status"] == "flagged"
    assert reputation.check_virustotal("http://a.com/", transport(404))["status"] == "unknown"
    assert reputation.check_virustotal("http://a.com/", transport(429))["status"] == "unavailable"
    assert reputation.check_virustotal("http://a.com/", transport(200, {"odd": 1}))["status"] == "unavailable"


def test_safe_browsing_responses(api_keys):
    hit = {"threats": [{"url": "a.com/", "threatTypes": ["SOCIAL_ENGINEERING"]}]}
    assert reputation.check_safe_browsing(["http://a.com/"], transport(200, hit))["status"] == "flagged"
    assert reputation.check_safe_browsing(["http://a.com/"], transport(200))["status"] == "clean"
    assert reputation.check_safe_browsing(["http://a.com/"], transport(403))["status"] == "unavailable"


def test_blocklist_hit_forces_high_risk(monkeypatch):
    monkeypatch.setattr(reputation, "check_safe_browsing", lambda urls: {"status": "flagged", "detail": "x"})
    result = scan_url("https://example.com")
    assert result["risk_level"] == "HIGH" and result["status"] == "Reported as dangerous"
