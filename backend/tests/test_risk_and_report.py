import unittest

from app.schemas.analysis import EvidenceFinding
from app.services.report_builder import build_report
from app.services.risk_scorer import SCORER_VERSION, score_findings


def finding(category: str, points: int, status: str = "observed") -> EvidenceFinding:
    return EvidenceFinding(
        category=category,
        description=f"Static finding: {category}.",
        severity="medium",
        source="url_scanner",
        verification_status=status,
        points=points,
    )


class RiskAndReportTests(unittest.TestCase):
    def test_provisional_score_bands_and_inconclusive_behavior(self):
        cases = [(8, "low"), (20, "guarded"), (40, "medium"), (60, "high"), (80, "critical")]
        for points, level in cases:
            with self.subTest(points=points):
                assessment = score_findings([finding(f"case_{points}", points)])
                self.assertEqual(assessment.risk_score, points)
                self.assertEqual(assessment.risk_level, level)
        no_evidence = score_findings([])
        self.assertIsNone(no_evidence.risk_score)
        self.assertEqual(no_evidence.risk_level, "inconclusive")
        ambiguous = score_findings([finding("unverified", 80, "unverified")])
        self.assertIsNone(ambiguous.risk_score)
        self.assertEqual(ambiguous.classification, "inconclusive")

    def test_report_is_compatible_cautious_and_persistable_without_raw_input(self):
        submitted = "https://private.example/path"
        scan = __import__("app.services.url_scanner", fromlist=["scan_url"]).scan_url(submitted)
        report, persisted = build_report("url", scan.findings, scan.limitations)
        self.assertEqual(report.type, "url")
        self.assertEqual(report.analysis_id, persisted.id)
        self.assertEqual(report.model_findings.evidence, [item.description for item in report.evidence])
        self.assertEqual(report.risk_level, "inconclusive")
        self.assertIsNone(report.risk_score)
        rendered = str(persisted.model_dump())
        self.assertNotIn(submitted, rendered)
        self.assertNotIn("secret", rendered)
        self.assertEqual(report.scanner_metadata["risk_scorer_version"], SCORER_VERSION)

    def test_clean_input_is_not_reported_as_safe(self):
        report, _ = build_report("message", [], ["Headers unavailable."])
        self.assertEqual(report.classification, "inconclusive")
        self.assertEqual(report.risk_level, "inconclusive")
        self.assertIsNone(report.risk_score)
        self.assertFalse(report.threats_found)

    def test_ai_findings_never_contribute_to_numeric_risk(self):
        deterministic = finding("urgency_pressure", 14)
        candidate = EvidenceFinding(category="fabricated", description="Unverified annotation.", severity="critical",
                                    source="groq_interpretation", verification_status="unverified", points=100)
        score = score_findings([deterministic, candidate])
        self.assertEqual(score.risk_score, 14)
        ai_only = score_findings([candidate])
        self.assertIsNone(ai_only.risk_score)
        self.assertEqual(ai_only.risk_level, "inconclusive")

