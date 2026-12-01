"""Runs all engines concurrently and combines their results into one ScanResult."""
from __future__ import annotations

import asyncio
import logging
import math
import time
from collections.abc import Sequence

from app.engines.base import BaseEngine
from app.engines.domain_ssl_engine import DomainSSLEngine
from app.engines.heuristic_engine import HeuristicEngine
from app.models import EngineResult, EngineVerdict, ScanResult, ScanVerdict
from app.url_utils import normalize_url

logger = logging.getLogger(__name__)

DEFAULT_ENGINE_TIMEOUT = 10.0  # seconds, per engine
HIGH_RISK_MIN_SCORE = 70
SUSPICIOUS_MIN_SCORE = 30
CORROBORATION_WEIGHT = 0.25


def compute_overall_score(results: Sequence[EngineResult]) -> int:
    """Strongest signal + 25% of every other engine's points, capped at 100.

    One confident engine is enough to raise the score (phishing sites often have valid
    SSL, so averaging would dilute real detections), while additional engines that agree
    push it higher. Engines that errored carry no signal and are ignored.
    """
    points = sorted((r.risk_points for r in results if r.verdict != EngineVerdict.ERROR), reverse=True)
    if not points:
        return 0
    score = points[0] + CORROBORATION_WEIGHT * sum(points[1:])
    return min(100, math.floor(score + 0.5))


def determine_verdict(score: int) -> ScanVerdict:
    if score >= HIGH_RISK_MIN_SCORE:
        return ScanVerdict.HIGH_RISK
    if score >= SUSPICIOUS_MIN_SCORE:
        return ScanVerdict.SUSPICIOUS
    return ScanVerdict.SAFE


def count_flagged(results: Sequence[EngineResult]) -> int:
    return sum(1 for r in results if r.is_flagged)


def default_engines() -> list[BaseEngine]:
    return [HeuristicEngine(), DomainSSLEngine()]


class Orchestrator:
    """Registers engines and scans a URL with all of them concurrently."""

    def __init__(
        self,
        engines: Sequence[BaseEngine] | None = None,
        engine_timeout: float = DEFAULT_ENGINE_TIMEOUT,
    ) -> None:
        self._engines: list[BaseEngine] = list(engines) if engines is not None else default_engines()
        self.engine_timeout = engine_timeout

    @property
    def engines(self) -> list[BaseEngine]:
        return list(self._engines)

    def register(self, engine: BaseEngine) -> None:
        self._engines.append(engine)

    async def scan(self, url: str) -> ScanResult:
        """Normalize `url` (raises InvalidURLError) then run every engine concurrently.

        total_engines counts every registered engine; engines that error or time out
        count in the total but never as a detection.
        """
        normalized = normalize_url(url)
        results = list(await asyncio.gather(*(self._run_engine(e, normalized) for e in self._engines)))
        score = compute_overall_score(results)
        return ScanResult(
            url=url,
            normalized_url=normalized,
            overall_score=score,
            verdict=determine_verdict(score),
            flagged_engines=count_flagged(results),
            total_engines=len(results),
            engine_results=results,
        )

    async def _run_engine(self, engine: BaseEngine, url: str) -> EngineResult:
        """Run one engine; a timeout or crash becomes an 'error' result, never an exception."""
        started = time.perf_counter()
        try:
            return await asyncio.wait_for(engine.scan(url), timeout=self.engine_timeout)
        except (asyncio.TimeoutError, TimeoutError):
            return engine.error_result(f"Timed out after {self.engine_timeout:g}s.", started)
        except Exception as exc:  # noqa: BLE001 - isolate engine failures
            logger.exception("Engine %s failed", engine.name)
            return engine.error_result(f"Engine failed: {type(exc).__name__}: {exc}", started)
