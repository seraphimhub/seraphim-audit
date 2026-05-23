import unittest

from seraphim_audit.checks.scoring import calculate_score, summarize
from seraphim_audit.models import Finding


def finding(severity: str) -> Finding:
    return Finding(
        id=f"test.{severity}",
        title="Test",
        severity=severity,
        category="test",
        description="desc",
        evidence="evidence",
        recommendation="fix",
    )


class ScoringTests(unittest.TestCase):
    def test_score_penalizes_findings(self) -> None:
        self.assertEqual(calculate_score([finding("high"), finding("low")]), 82)

    def test_summary_contains_all_keys(self) -> None:
        result = summarize([finding("medium"), finding("info")])
        self.assertEqual(result["medium"], 1)
        self.assertEqual(result["info"], 1)
        self.assertEqual(result["total"], 2)
        self.assertEqual(result["critical"], 0)


if __name__ == "__main__":
    unittest.main()

