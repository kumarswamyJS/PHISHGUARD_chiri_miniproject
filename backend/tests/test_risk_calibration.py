import unittest

from pydantic import ValidationError

from app.config import Settings
from app.schemas.analysis import EvidenceFinding
from app.services.risk_scorer import SCORER_VERSION, score_findings


def signal(category, points, source="url_scanner", *, status="observed", provenance=None):
    values = {
        "category": category,
        "description": "A generic deterministic review signal.",
        "severity": "medium",
        "source": source,
        "verification_status": status,
        "points": points,
    }
    if provenance:
        values["provenance"] = provenance
    return EvidenceFinding(**values)


class RiskCalibrationTests(unittest.TestCase):
    def test_representative_inputs_use_the_same_default_bands(self):
        fixtures = [
            ("url", [signal("unencrypted_scheme", 8, "url_scanner")], 8, "low"),
            ("message", [signal("urgency_pressure", 14, "message_scanner"), signal("credential_request_language", 16, "message_scanner")], 30, "guarded"),
            ("screenshot", [signal("financial_request_language", 16, "screenshot_ocr_scanner"), signal("link_shortener", 14, "screenshot_qr_scanner"), signal("brand_in_subdomain", 28, "screenshot_qr_scanner")], 58, "medium"),
            ("message", [signal("a", 30, "message_scanner"), signal("b", 30, "message_scanner")], 60, "high"),
            ("screenshot", [signal("a", 40, "screenshot_ocr_scanner"), signal("b", 40, "screenshot_qr_scanner")], 80, "critical"),
        ]
        for analysis_type, findings, expected_score, expected_band in fixtures:
            with self.subTest(analysis_type=analysis_type, expected_band=expected_band):
                assessment = score_findings(findings, analysis_type=analysis_type)
                self.assertEqual((assessment.risk_score, assessment.risk_level), (expected_score, expected_band))
                self.assertEqual(assessment.scoring_metadata.ruleset_version, "evidence-points-v1")
                self.assertEqual(assessment.scoring_metadata.calibration_status, "uncalibrated_heuristic")
                self.assertEqual(assessment.scoring_metadata.scorer_version, SCORER_VERSION)

    def test_duplicate_categories_take_highest_points_once_and_cap_at_100(self):
        duplicate = score_findings([signal("shared", 20), signal("shared", 35, "message_scanner")])
        self.assertEqual(duplicate.risk_score, 35)
        self.assertEqual(duplicate.scoring_metadata.duplicate_category_count, 1)
        capped = score_findings([signal(f"signal_{n}", 25) for n in range(5)])
        self.assertEqual(capped.risk_score, 100)
        self.assertEqual(capped.scoring_metadata.score_cap, 100)

    def test_configured_thresholds_are_applied_and_versioned(self):
        settings = Settings(_env_file=None, app_env="test", risk_ruleset_version="fixture-v2",
                            risk_band_guarded_min=10, risk_band_medium_min=30,
                            risk_band_high_min=50, risk_band_critical_min=70)
        result = score_findings([signal("boundary", 30)], settings=settings)
        self.assertEqual(result.risk_level, "medium")
        self.assertEqual(result.scoring_metadata.ruleset_version, "fixture-v2")
        self.assertEqual(result.scoring_metadata.band_thresholds["critical_min"], 70)
        with self.assertRaises(ValidationError):
            Settings(_env_file=None, risk_band_guarded_min=40, risk_band_medium_min=30)

    def test_unverified_ai_zero_point_and_conflicting_signals_are_inconclusive(self):
        for finding in (
            signal("unknown", 80, "url_scanner", status="unverified"),
            signal("ai", 100, "groq_interpretation", status="observed"),
            signal("qr_link_present", 0, "screenshot_qr_scanner"),
        ):
            with self.subTest(source=finding.source):
                result = score_findings([finding])
                self.assertIsNone(result.risk_score)
                self.assertEqual(result.risk_level, "inconclusive")
                self.assertIsNotNone(result.scoring_metadata.inconclusive_reason)
        conflict = score_findings([signal("sender_signal", 18, "message_scanner", status="conflicting")])
        self.assertIsNone(conflict.risk_score)
        self.assertEqual(conflict.scoring_metadata.inconclusive_reason, "conflicting_signals")
        self.assertEqual(conflict.scoring_metadata.conflicting_categories, ["sender_signal"])

    def test_confidence_does_not_exceed_moderate_without_empirical_calibration(self):
        result = score_findings([signal(f"c{n}", 10) for n in range(8)])
        self.assertEqual(result.confidence_level, "moderate")
        self.assertIn("not a probability", result.confidence_rationale)

