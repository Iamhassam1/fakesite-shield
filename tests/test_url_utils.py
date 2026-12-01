import pytest

from app.url_utils import (
    InvalidURLError,
    normalize_url,
    registrable_domain,
    subdomain_labels,
)


def test_adds_https_and_lowercases_host():
    assert normalize_url("  Example.COM ") == "https://example.com/"


def test_drops_fragment_and_default_port_keeps_custom_port():
    assert normalize_url("https://example.com:443/a?b=1#frag") == "https://example.com/a?b=1"
    assert normalize_url("http://example.com:8080/x") == "http://example.com:8080/x"


def test_keeps_userinfo_so_at_trick_is_detectable():
    assert normalize_url("https://google.com@Evil.com/") == "https://google.com@evil.com/"


def test_scheme_less_host_with_port_is_accepted():
    assert normalize_url("example.com:8080/path") == "https://example.com:8080/path"


def test_decimal_ip_is_converted():
    assert normalize_url("http://3232235777/") == "http://192.168.1.1/"


@pytest.mark.parametrize(
    "bad",
    [
        "", "   ", "javascript:alert(1)", "data:text/html,hi", "file:///etc/passwd",
        "ftp://example.com", "mailto:a@b.com", "https://localhost/", "https://exa mple.com",
        "https://example.com:99999", "https://-bad-.com", "http://" + "a" * 3000 + ".com",
    ],
)
def test_rejects_invalid_urls(bad):
    with pytest.raises(InvalidURLError):
        normalize_url(bad)


def test_registrable_domain_and_subdomains():
    assert registrable_domain("a.b.paypal.co.uk") == "paypal.co.uk"
    assert registrable_domain("www.example.com") == "example.com"
    assert subdomain_labels("a.b.example.com") == ["a", "b"]
    assert subdomain_labels("example.com") == []
