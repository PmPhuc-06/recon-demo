"""Data models for reconnaissance findings and reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal

Category = Literal["organization", "network", "system"]
VALID_CATEGORIES: frozenset[str] = frozenset({"organization", "network", "system"})


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Finding:
    """Single reconnaissance observation produced by a module."""

    module: str
    category: Category
    target: str
    source: str
    passive: bool
    data: dict[str, Any]
    timestamp: str
    evidence_path: str | None = None
    ceh_ref: str | None = None
    error: str | None = None

    def __post_init__(self) -> None:
        if self.category not in VALID_CATEGORIES:
            raise ValueError(
                f"Invalid finding category {self.category!r}; "
                f"expected one of {sorted(VALID_CATEGORIES)}."
            )

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding into a plain dictionary."""
        return asdict(self)


@dataclass
class ReconReport:
    """Aggregated reconnaissance report across modules."""

    target: str
    scope: str
    findings: list[Finding]
    started_at: str
    finished_at: str | None
    summary: dict[str, Any]
    risk_notes: list[str]
    ai_analysis: dict[str, Any] | None = None

    def finalize(self) -> str:
        """Set finished_at to the current UTC timestamp and return it."""
        self.finished_at = utc_now_iso()
        return self.finished_at

    @property
    def generated_at(self) -> str | None:
        """Return finished_at for consistent report timestamps across formats."""
        return self.finished_at

    def to_dict(self) -> dict[str, Any]:
        """Serialize the report into a plain dictionary."""
        return {
            "target": self.target,
            "scope": self.scope,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "generated_at": self.generated_at,
            "summary": self.summary,
            "risk_notes": list(self.risk_notes),
            "ai_analysis": self.ai_analysis,
            "findings": [finding.to_dict() for finding in self.findings],
        }
