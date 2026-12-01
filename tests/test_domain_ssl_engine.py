import asyncio
import socket
import ssl
import time

import pytest

from app.engines.domain_ssl_engine import DomainSSLEngine
from app.models import EngineVerdict


def make_cert(days_from_now: float) -> dict:
    expiry = time.gmtime(time.time() + days_from_now * 86400)
    return {"notAfter": time.strftime("%b %d %H:%M:%S %Y GMT", expiry)}


class FakeEngine(DomainSSLEngine):
    """DomainSSLEngine with the two network primitives replaced."""

    def __init__(self, dns=None, cert=None, resolver_ok=True, **kwargs):
        super().__init__(**kwargs)
        self._dns, self._cert, self._resolver_ok = dns, cert, resolver_ok

    async def _resolver_works(self):
        return self._resolver_ok

    async def _resolve_dns(self, host):
        if isinstance(self._dns, BaseException):
            raise self._dns
        return self._dns

    async def _fetch_certificate(self, host, port):
        if isinstance(self._cert, BaseException):
            raise self._cert
        return self._cert


def scan(engine, url="https://example.com/"):
    return asyncio.run(engine.scan(url))


def test_valid_domain_and_certificate_is_clean():
    result = scan(FakeEngine(dns=["93.184.216.34"], cert=make_cert(90)))
    assert result.verdict == EngineVerdict.CLEAN
    assert result.risk_points == 0
    assert "valid" in result.summary.lower()


def test_unresolvable_domain_is_high_risk():
    err = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    result = scan(FakeEngine(dns=err))
    assert result.verdict == EngineVerdict.MALICIOUS
    assert "does not resolve" in result.summary.lower()


def test_offline_resolver_is_error_not_false_positive():
    err = socket.gaierror(socket.EAI_NONAME, "Name or service not known")
    result = scan(FakeEngine(dns=err, resolver_ok=False))
    assert result.verdict == EngineVerdict.ERROR
    assert result.risk_points == 0
    assert "resolver unavailable" in result.summary.lower()


def test_canary_uses_resolver_for_known_good_host():
    class Probe(DomainSSLEngine):
        async def _resolve_dns(self, host):
            if host == "example.com":
                return ["93.184.216.34"]
            raise socket.gaierror(socket.EAI_NONAME, "nope")

    assert asyncio.run(Probe()._resolver_works()) is True
    result = asyncio.run(Probe().scan("https://no-such-domain-xyz.com/"))
    assert result.verdict == EngineVerdict.MALICIOUS  # resolver healthy -> genuine NXDOMAIN


def test_dns_temporary_failure_is_error_not_detection():
    err = socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")
    result = scan(FakeEngine(dns=err))
    assert result.verdict == EngineVerdict.ERROR
    assert result.risk_points == 0


def test_dns_timeout_falls_back_to_error():
    result = scan(FakeEngine(dns=asyncio.TimeoutError()))
    assert result.verdict == EngineVerdict.ERROR
    assert "timed out" in result.summary.lower()


def test_invalid_certificate_is_flagged():
    exc = ssl.SSLCertVerificationError(1, "certificate verify failed")
    exc.verify_message = "self-signed certificate"
    result = scan(FakeEngine(dns=["1.2.3.4"], cert=exc))
    assert result.verdict == EngineVerdict.SUSPICIOUS
    assert "self-signed" in " ".join(result.findings)


def test_expired_certificate_is_flagged():
    result = scan(FakeEngine(dns=["1.2.3.4"], cert=make_cert(-5)))
    assert result.risk_points >= 50
    assert "expired" in result.summary.lower()


def test_certificate_expiring_soon_adds_warning():
    result = scan(FakeEngine(dns=["1.2.3.4"], cert=make_cert(5)))
    assert result.risk_points == 10
    assert result.verdict == EngineVerdict.CLEAN
    assert "expires in" in result.findings[0]


def test_no_https_service():
    result = scan(FakeEngine(dns=["1.2.3.4"], cert=ConnectionRefusedError()))
    assert result.risk_points == 15
    assert "no https service" in result.summary.lower()


def test_ssl_timeout_is_inconclusive_not_fatal():
    result = scan(FakeEngine(dns=["1.2.3.4"], cert=asyncio.TimeoutError()))
    assert result.verdict == EngineVerdict.CLEAN
    assert any("timed out" in f for f in result.findings)


def test_real_ssl_timeout_path_via_wait_for():
    class Slow(FakeEngine):
        async def _fetch_certificate(self, host, port):
            await asyncio.sleep(5)

    result = scan(Slow(dns=["1.2.3.4"], ssl_timeout=0.05))
    assert any("timed out" in f for f in result.findings)


def test_private_address_resolution_is_flagged():
    result = scan(FakeEngine(dns=["127.0.0.1"], cert=make_cert(90)))
    assert result.risk_points == 25
    assert any("private" in f for f in result.findings)


def test_ip_host_skips_dns():
    engine = FakeEngine(dns=RuntimeError("DNS must not be called"), cert=make_cert(90))
    result = scan(engine, "https://8.8.8.8/")
    assert result.verdict == EngineVerdict.CLEAN


def test_missing_hostname_returns_error():
    assert scan(FakeEngine(dns=[]), "not-a-url").verdict == EngineVerdict.ERROR
