from __future__ import annotations

from collections import Counter

from seraphim_audit.models import Finding


PENALTY = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}


def summarize(findings: list[Finding]) -> dict[str, int]:
    counter = Counter(finding.severity for finding in findings)
    return {
        "critical": counter.get("critical", 0),
        "high": counter.get("high", 0),
        "medium": counter.get("medium", 0),
        "low": counter.get("low", 0),
        "info": counter.get("info", 0),
        "total": len(findings),
    }


def calculate_score(findings: list[Finding]) -> int:
    penalty = sum(PENALTY.get(finding.severity, 0) for finding in findings)
    return max(0, min(100, 100 - penalty))

