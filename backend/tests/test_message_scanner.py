import unittest

from pydantic import ValidationError

from app.schemas.analysis import MessageAnalysisRequest
from app.services.message_scanner import scan_message


class MessageScannerTests(unittest.TestCase):
    def test_validates_message_bounds_and_empty_content(self):
        with self.assertRaises(ValidationError):
            MessageAnalysisRequest(text="   ")
        with self.assertRaises(ValidationError):
            MessageAnalysisRequest(text="x" * 20001)
        self.assertEqual(len(MessageAnalysisRequest(text="hello").text), 5)

    def test_detects_urgency_credentials_payment_and_embedded_url_signals(self):
        submitted = "URGENT: verify your account password immediately using http://paypal.example.test/confirm?token=do-not-echo"
        result = scan_message(submitted)
        categories = {finding.category for finding in result.findings}
        self.assertIn("urgency_pressure", categories)
        self.assertIn("credential_request_language", categories)
        self.assertIn("embedded_brand_in_subdomain", categories)
        self.assertIn("embedded_sensitive_or_redirect_query", categories)
        self.assertEqual(result.suspicious_link_strings, ["Embedded link 1 (content withheld)"])
        serialized = " ".join(item.description for item in result.findings) + " " + " ".join(result.suspicious_link_strings)
        self.assertNotIn("do-not-echo", serialized)
        self.assertNotIn("paypal.example.test", serialized)

    def test_notes_missing_headers_and_does_not_claim_authentication_verification(self):
        result = scan_message("Please review the attached invoice.")
        self.assertTrue(any("Raw email headers were not supplied" in item for item in result.limitations))
        headerish = scan_message("From: ceo@example.test\nAuthentication-Results: spf=pass\nPlease pay now")
        self.assertTrue(any("not independently authenticated" in item for item in headerish.limitations))
        self.assertFalse(any("SPF passed" in item for item in headerish.limitations))

    def test_extracts_bare_domain_links_without_emitting_the_domain(self):
        result = scan_message("Please review the notice at paypal.example.test/account")
        self.assertEqual(result.suspicious_link_strings, ["Embedded link 1 (content withheld)"])
        self.assertTrue(any(item.category.startswith("embedded_") for item in result.findings))
        self.assertNotIn("paypal.example.test", str(result))

