import asyncio

import pytest

from app.engines.heuristic_engine import HeuristicEngine, is_lookalike
from app.models import EngineVerdict

engine = HeuristicEngine()


def scan(url):
    return asyncio.run(engine.scan(url))


def texts(result):
    return " | ".join(result.findings).lower()


@pytest.mark.parametrize(
    "url",
    [
        "https://www.google.com/",
        "https://www.google.co.uk/",
        "https://www.paypal.com/signin",
        "https://accounts.google.com/",
        "https://login.microsoftonline.com/",
        "https://lh3.googleusercontent.com/photo",
        "https://github.com/anthropics",
        "https://www.pineapple.com/",
    ],
)
def test_legitimate_urls_are_clean(url):
    result = scan(url)
    assert result.verdict == EngineVerdict.CLEAN, result.findings
    assert result.risk_points < 20


@pytest.mark.parametrize(
    "url",
    [
        "https://paypa1.com/",
        "https://g00gle.com/",
        "https://goggle.com/",
        "https://arnazon.com/",
        "https://micros0ft.com/",
        "https://faceb00k-login.net/",
        "https://paypall.com/",
    ],
)
def test_typosquatting_is_flagged(url):
    result = scan(url)
    assert result.risk_points >= 55
    assert "typosquatting" in texts(result)


def test_exact_brand_on_unofficial_domain():
    result = scan("https://amazon-deals.com/")
    assert result.verdict == EngineVerdict.SUSPICIOUS
    assert "unofficial domain" in texts(result)


def test_brand_as_subdomain_of_risky_domain_is_malicious():
    result = scan("https://paypal.com.secure-update.tk/login")
    assert result.verdict == EngineVerdict.MALICIOUS
    assert "subdomain" in texts(result)
    assert "risky top-level domain" in texts(result)


def test_brand_findings_are_not_double_counted():
    result = scan("https://paypa1.com/")
    assert result.risk_points == 55  # strongest brand finding only


def test_multiple_signals_reach_malicious():
    result = scan("http://apple-support.xyz/verify")
    assert result.verdict == EngineVerdict.MALICIOUS


def test_raw_ip_url():
    result = scan("http://203.0.113.5/paypal/login")
    assert result.verdict == EngineVerdict.SUSPICIOUS
    assert "raw ip" in texts(result)


def test_at_symbol_trick():
    result = scan("https://google.com@evil-site.com/")
    assert result.verdict == EngineVerdict.SUSPICIOUS
    assert "'@'" in texts(result)
    assert "evil-site.com" in texts(result)


def test_excessive_subdomains():
    result = scan("https://a.b.c.d.example.com/")
    assert "excessive subdomains" in texts(result)
    assert not any("excessive subdomains" in f.lower() for f in scan("https://a.b.c.example.com/").findings)


def test_excessive_hyphens():
    result = scan("https://my-very-safe-shop.com/")
    assert "excessive hyphens" in texts(result)


def test_risky_tld():
    result = scan("https://freeprize.xyz/")
    assert result.verdict == EngineVerdict.SUSPICIOUS
    assert ".xyz" in texts(result)


def test_suspicious_keywords_in_host_and_path():
    result = scan("https://secure-login-verify.example.com/account/update")
    assert "hostname" in texts(result) and "path" in texts(result)
    assert result.risk_points >= 20


def test_punycode_domain():
    assert "punycode" in texts(scan("https://xn--ggle-0nda.com/"))


def test_score_is_capped_at_100():
    result = scan("http://paypa1.secure-login-verify-account-update.a.b.c.d.tk@203.0.113.9/login")
    assert 0 <= result.risk_points <= 100


def test_result_is_explainable():
    result = scan("https://paypa1.com/")
    assert result.engine_name == HeuristicEngine.name
    assert result.summary and result.findings and result.duration_ms >= 0


def test_is_lookalike_helper():
    assert is_lookalike("paypa1", "paypal")
    assert is_lookalike("gooogle", "google")
    assert not is_lookalike("google", "google")
    assert not is_lookalike("ample", "apple")  # short brands: no fuzzy matching
