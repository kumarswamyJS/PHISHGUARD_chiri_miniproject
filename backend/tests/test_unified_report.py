import unittest

from app.schemas.analysis import EvidenceFinding
from app.services.report_builder import build_report


def finding(category, source, points=18):
    return EvidenceFinding(category=category, description="A generic observed signal.", severity="medium",
                           source=source, verification_status="observed", points=points)


class UnifiedReportTests(unittest.TestCase):
    def test_all_analysis_types_have_the_same_versioned_contract(self):
        cases = [
            ("url", [finding("ip_literal_host", "url_scanner")], {}),
            ("message", [finding("urgency_pressure", "message_scanner")], {"suspicious_link_strings": ["Embedded link 1 (content withheld)"]}),
            ("screenshot", [finding("credential_request_language", "screenshot_ocr_scanner")], {
                "extracted_text": "Raw OCR should be response-only",
                "decoded_qr_contents": ["https://private.invalid/?token=do-not-store"],
            }),
        ]
        expected = {
            "analysis_id", "type", "classification", "risk_level", "model_version", "model_id", "model_revision",
            "model_findings", "suspicious_link_strings", "extracted_text", "decoded_qr_contents", "notice",
            "created_at", "schema_version", "risk_score", "threats_found", "red_flags", "confidence",
            "limitations", "evidence", "scanner_metadata", "scoring_metadata",
        }
        for analysis_type, findings, extra in cases:
            with self.subTest(type=analysis_type):
                report, record = build_report(analysis_type, findings, [], **extra)
                rendered = report.model_dump()
                self.assertTrue(expected.issubset(rendered))
                self.assertEqual(report.schema_version, 2)
                self.assertEqual(report.created_at.__class__, int)
                self.assertEqual(report.model_findings.evidence, [item.description for item in report.evidence])
                self.assertEqual(report.analysis_id, record.id)
                self.assertEqual(record.report_schema_version, 2)
                self.assertEqual(report.scoring_metadata.ruleset_version, report.scanner_metadata["risk_ruleset_version"])

    def test_inconclusive_report_has_null_score_and_explains_why(self):
        report, record = build_report("screenshot", [finding("qr_link_present", "screenshot_qr_scanner", 0)], [])
        self.assertEqual(report.classification, "inconclusive")
        self.assertEqual(report.risk_level, "inconclusive")
        self.assertIsNone(report.risk_score)
        self.assertIn("not a safe verdict", " ".join(report.limitations))
        self.assertIsNone(record.risk_score)
        self.assertEqual(record.report_data["scoring_metadata"]["inconclusive_reason"], "insufficient_verified_evidence")

    def test_raw_screenshot_text_and_qr_data_stay_out_of_persistence(self):
        raw_ocr = "private account text"
        raw_qr = "https://private.invalid/?token=very-secret"
        report, record = build_report("screenshot", [finding("urgency_pressure", "screenshot_ocr_scanner")], [],
                                      extracted_text=raw_ocr, decoded_qr_contents=[raw_qr])
        self.assertEqual(report.extracted_text, raw_ocr)
        self.assertEqual(report.decoded_qr_contents, [raw_qr])
        saved = str(record.model_dump())
        self.assertNotIn(raw_ocr, saved)
        self.assertNotIn(raw_qr, saved)
        self.assertNotIn("very-secret", saved)

    def test_suspicious_link_compatibility_field_only_accepts_redacted_labels(self):
        report, record = build_report(
            "message", [finding("link_shortener", "embedded_url_scanner")], [],
            suspicious_link_strings=["https://private.invalid/?token=private", "Embedded link 2 (content withheld)"],
        )
        self.assertEqual(report.suspicious_link_strings, ["Embedded link 2 (content withheld)"])
        rendered = str(record.model_dump())
        self.assertNotIn("private.invalid", rendered)
        self.assertNotIn("private", rendered)

