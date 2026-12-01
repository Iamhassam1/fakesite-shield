"""Strategy-pattern base class: every detection engine plugs in by subclassing this."""
from __future__ import annotations

import time
from abc import ABC, abstractmethod
from typing import ClassVar

from app.models import EngineResult, EngineVerdict

# risk_points -> engine verdict thresholds
SUSPICIOUS_THRESHOLD = 20
MALICIOUS_THRESHOLD = 60


def verdict_from_points(points: int) -> EngineVerdict:
    if points >= MALICIOUS_THRESHOLD:
        return EngineVerdict.MALICIOUS
    if points >= SUSPICIOUS_THRESHOLD:
        return EngineVerdict.SUSPICIOUS
    return EngineVerdict.CLEAN


class BaseEngine(ABC):
    """Contract: implement `async scan(url) -> EngineResult`."""

    name: ClassVar[str] = "Base Engine"

    @abstractmethod
    async def scan(self, url: str) -> EngineResult:
        """Analyse a normalized URL and return an explainable result."""

    # ---- helpers so engines build consistent results -------------------------------
    def build_result(
        self,
        risk_points: int,
        summary: str,
        findings: list[str],
        started: float,
        verdict: EngineVerdict | None = None,
    ) -> EngineResult:
        points = max(0, min(100, int(risk_points)))
        return EngineResult(
            engine_name=self.name,
            verdict=verdict or verdict_from_points(points),
            risk_points=points,
            summary=summary,
            findings=findings,
            duration_ms=self._elapsed_ms(started),
        )

    def error_result(self, message: str, started: float) -> EngineResult:
        """Result for an engine that could not complete (never counts as a detection)."""
        return EngineResult(
            engine_name=self.name,
            verdict=EngineVerdict.ERROR,
            risk_points=0,
            summary=message,
            findings=[message],
            duration_ms=self._elapsed_ms(started),
        )

    @staticmethod
    def _elapsed_ms(started: float) -> int:
        return max(0, int((time.perf_counter() - started) * 1000))
