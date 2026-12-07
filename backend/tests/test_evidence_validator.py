import unittest

from app.schemas.analysis import EvidenceFinding
from app.services.evidence_validator import validate_candidates


class EvidenceValidationTests(unittest.TestCase):
    def setUp(self):
        self.finding = EvidenceFinding(category="urgency_pressure", description="Static urgency signal.", severity="medium", source="message_scanner", points=14)

    def test_correlated_candidate_is_unverified_and_zero_point(self):
        result = validate_candidates({"findings": [{"category": "urgency_pressure", "interpretation": "The wording warrants a careful review."}]}, [self.finding], "Urgent, act immediately")
        self.assertEqual(result.accepted, 1)
        self.assertEqual(result.findings[0].source, "groq_interpretation")
        self.assertEqual(result.findings[0].verification_status, "unverified")
        self.assertEqual(result.findings[0].points, 0)
        self.assertNotIn("wording", result.findings[0].description)

    def test_ungrounded_category_schema_and_echo_are_rejected(self):
        result = validate_candidates({"findings": [
            {"category": "new_claim", "interpretation": "There is malware."},
            {"category": "urgency_pressure", "interpretation": "https://private.example/login"},
            {"category": "urgency_pressure", "interpretation": "Urgent act immediately with your password now"},
            {"category": "urgency_pressure", "interpretation": "Fine", "severity": "critical"},
        ]}, [self.finding], "Urgent act immediately with your password now")
        self.assertEqual(result.accepted, 0)
        self.assertEqual(result.rejected, 4)

    def test_malformed_top_level_schema_rejected(self):
        result = validate_candidates({"findings": [], "risk_score": 100}, [self.finding], "text")
        self.assertEqual(result.findings, [])
        self.assertEqual(result.rejected, 1)
