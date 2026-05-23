from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


SEVERITY_ORDER = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


@dataclass(frozen=True)
class Finding:
    id: str
    title: str
    severity: str
    category: str
    description: str
    evidence: str
    recommendation: str
    url: str | None = None
    references: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "description": self.description,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "url": self.url,
            "references": list(self.references),
        }


@dataclass
class PageSnapshot:
    url: str
    status: int | None
    final_url: str
    title: str | None = None
    content_type: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "status": self.status,
            "final_url": self.final_url,
            "title": self.title,
            "content_type": self.content_type,
            "error": self.error,
        }


@dataclass
class AuditResult:
    target: str
    normalized_url: str
    started_at: datetime
    finished_at: datetime
    score: int
    summary: dict[str, int]
    findings: list[Finding]
    pages: list[PageSnapshot]
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def duration_seconds(self) -> float:
        return round((self.finished_at - self.started_at).total_seconds(), 3)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "normalized_url": self.normalized_url,
            "started_at": self.started_at.astimezone(timezone.utc).isoformat(),
            "finished_at": self.finished_at.astimezone(timezone.utc).isoformat(),
            "duration_seconds": self.duration_seconds,
            "score": self.score,
            "summary": dict(self.summary),
            "findings": [finding.to_dict() for finding in self.findings],
            "pages": [page.to_dict() for page in self.pages],
            "metadata": dict(self.metadata),
        }


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda item: (-SEVERITY_ORDER.get(item.severity, -1), item.category, item.id, item.url or ""),
    )

