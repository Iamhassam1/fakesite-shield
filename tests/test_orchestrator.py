import asyncio

import pytest

from app.engines.base import BaseEngine
from app.models import EngineResult, EngineVerdict, ScanVerdict
from app.orchestrator import (
    Orchestrator,
    compute_overall_score,
    count_flagged,
    determine_verdict,
)
from app.url_utils import InvalidURLError


class StubEngine(BaseEngine):
    def __init__(self, name, points, delay=0.0):
        self.name = name
        self._points, self._delay = points, delay

    async def scan(self, url):
        import time
        started = time.perf_counter()
        await asyncio.sleep(self._delay)
        return self.build_result(self._points, f"{self.name} done", [], started)


class CrashingEngine(BaseEngine):
    name = "Crasher"

    async def scan(self, url):
        raise RuntimeError("boom")


def result(points, verdict=None):
    from app.engines.base import verdict_from_points
    return EngineResult(
        engine_name="x", verdict=verdict or verdict_from_points(points),
        risk_points=points, summary="", findings=[], duration_ms=0,
    )


# ---- pure scoring logic ------------------------------------------------------------
def test_score_no_results_is_zero():
    assert compute_overall_score([]) == 0


def test_score_is_strongest_plus_quarter_of_rest():
    assert compute_overall_score([result(80), result(40)]) == 90
    assert compute_overall_score([result(60), result(0)]) == 60


def test_score_capped_at_100():
    assert compute_overall_score([result(100), result(100), result(100)]) == 100


def test_score_ignores_errored_engines():
    errored = result(0, EngineVerdict.ERROR)
    assert compute_overall_score([errored]) == 0
    assert compute_overall_score([errored, result(50)]) == 50


@pytest.mark.parametrize(
    "score,expected",
    [
        (0, ScanVerdict.SAFE), (29, ScanVerdict.SAFE),
        (30, ScanVerdict.SUSPICIOUS), (69, ScanVerdict.SUSPICIOUS),
        (70, ScanVerdict.HIGH_RISK), (100, ScanVerdict.HIGH_RISK),
    ],
)
def test_verdict_thresholds(score, expected):
    assert determine_verdict(score) == expected


def test_count_flagged_counts_suspicious_and_malicious_only():
    results = [result(0), result(30), result(80), result(0, EngineVerdict.ERROR)]
    assert count_flagged(results) == 2


# ---- orchestration -------------------------------------------------------------------
def test_scan_combines_engines_and_ratio():
    orch = Orchestrator([StubEngine("A", 80), StubEngine("B", 40), StubEngine("C", 0)])
    scan = asyncio.run(orch.scan("example.com"))
    assert scan.normalized_url == "https://example.com/"
    assert scan.overall_score == 90
    assert scan.verdict == ScanVerdict.HIGH_RISK
    assert (scan.flagged_engines, scan.total_engines) == (2, 3)
    assert scan.detection_ratio == "2 / 3"
    assert scan.model_dump()["detection_ratio"] == "2 / 3"


def test_engines_run_concurrently():
    orch = Orchestrator([StubEngine(f"E{i}", 0, delay=0.3) for i in range(4)])
    import time
    t0 = time.perf_counter()
    asyncio.run(orch.scan("https://example.com"))
    assert time.perf_counter() - t0 < 0.9  # sequential would be >= 1.2s


def test_slow_engine_times_out_without_breaking_scan():
    orch = Orchestrator([StubEngine("Fast", 50), StubEngine("Slow", 90, delay=2)], engine_timeout=0.1)
    scan = asyncio.run(orch.scan("https://example.com"))
    by_name = {r.engine_name: r for r in scan.engine_results}
    assert by_name["Slow"].verdict == EngineVerdict.ERROR
    assert "timed out" in by_name["Slow"].summary.lower()
    assert scan.overall_score == 50
    assert (scan.flagged_engines, scan.total_engines) == (1, 2)


def test_crashing_engine_is_isolated():
    orch = Orchestrator([CrashingEngine(), StubEngine("OK", 0)])
    scan = asyncio.run(orch.scan("https://example.com"))
    crashed = next(r for r in scan.engine_results if r.engine_name == "Crasher")
    assert crashed.verdict == EngineVerdict.ERROR and "boom" in crashed.summary
    assert scan.verdict == ScanVerdict.SAFE


def test_invalid_url_raises_before_engines_run():
    with pytest.raises(InvalidURLError):
        asyncio.run(Orchestrator([StubEngine("A", 0)]).scan("javascript:alert(1)"))


def test_register_adds_engine():
    orch = Orchestrator([])
    orch.register(StubEngine("A", 0))
    assert len(orch.engines) == 1


def test_default_orchestrator_end_to_end_offline(monkeypatch):
    """Real engines, DNS/SSL stubbed: a typosquat should be flagged by the heuristic engine."""
    from app.engines.domain_ssl_engine import DomainSSLEngine

    async def fake_dns(self, host):
        return ["93.184.216.34"]

    async def fake_cert(self, host, port):
        return {}

    monkeypatch.setattr(DomainSSLEngine, "_resolve_dns", fake_dns)
    monkeypatch.setattr(DomainSSLEngine, "_fetch_certificate", fake_cert)
    scan = asyncio.run(Orchestrator().scan("https://paypa1-secure-login.com/"))
    assert scan.total_engines == 2
    assert scan.flagged_engines == 1
    assert scan.verdict in (ScanVerdict.SUSPICIOUS, ScanVerdict.HIGH_RISK)
