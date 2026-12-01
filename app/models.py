"""Pydantic data models shared by engines, the orchestrator and (later) the API/DB."""
from __future__ import annotations

from enum import Enum

from pydantic import BaseModel, Field, computed_field


class EngineVerdict(str, Enum):
    """Verdict of a single detection engine (matches `engine_results.verdict`)."""

    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    ERROR = "error"


class ScanVerdict(str, Enum):
    """Overall verdict of a scan (matches `scans.verdict`)."""

    SAFE = "Safe"
    SUSPICIOUS = "Suspicious"
    HIGH_RISK = "High Risk"


class EngineResult(BaseModel):
    """Explainable output every engine must return."""

    engine_name: str
    verdict: EngineVerdict
    risk_points: int = Field(ge=0, le=100)
    summary: str
    findings: list[str] = Field(default_factory=list)
    duration_ms: int = Field(ge=0)

    @property
    def is_flagged(self) -> bool:
        """An engine 'detects' the URL when it reports suspicious or malicious."""
        return self.verdict in (EngineVerdict.SUSPICIOUS, EngineVerdict.MALICIOUS)


class ScanResult(BaseModel):
    """Combined result of running all engines against one URL."""

    url: str
    normalized_url: str
    overall_score: int = Field(ge=0, le=100)
    verdict: ScanVerdict
    flagged_engines: int = Field(ge=0)
    total_engines: int = Field(ge=0)
    engine_results: list[EngineResult]

    @computed_field  # type: ignore[prop-decorator]
    @property
    def detection_ratio(self) -> str:
        """VirusTotal-style 'X / Y' string."""
        return f"{self.flagged_engines} / {self.total_engines}"
