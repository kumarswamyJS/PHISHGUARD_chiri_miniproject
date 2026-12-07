import unittest

from pydantic import ValidationError

from app.schemas.analysis import URLAnalysisRequest
from app.services.url_scanner import scan_url


class URLScannerTests(unittest.TestCase):
    def test_rejects_malformed_or_unsupported_url_without_network_access(self):
        for value in ("", "example.com", "ftp://example.com", "http://[bad", "https://example.com:abc"):
            with self.subTest(value=value), self.assertRaises(ValidationError):
                URLAnalysisRequest(url=value)

    def test_detects_passive_url_indicators_without_echoing_destination(self):
        submitted = "http://paypal.account.example.test:8080/login?token=secret-value"
        result = scan_url(URLAnalysisRequest(url=submitted).url)
        categories = {finding.category for finding in result.findings}
        self.assertTrue({"unencrypted_scheme", "brand_in_subdomain", "unusual_port", "sensitive_or_redirect_query"}.issubset(categories))
        rendered = " ".join(item.description + " " + str(item.observed_value) for item in result.findings)
        self.assertNotIn(submitted, rendered)
        self.assertNotIn("secret-value", rendered)
        self.assertTrue(any("did not fetch" in item for item in result.limitations))

    def test_detects_ip_literals_punycode_and_shorteners(self):
        cases = [
            ("https://192.0.2.10/login", "ip_literal_host"),
            ("https://xn--pple-43d.com", "internationalized_host"),
            ("https://bit.ly/abc123", "link_shortener"),
        ]
        for url, expected in cases:
            with self.subTest(url=url):
                result = scan_url(url)
                self.assertIn(expected, {finding.category for finding in result.findings})

    def test_detects_userinfo_and_nonstandard_port(self):
        result = scan_url("https://trusted.example@evil.example:8443/path")
        categories = {finding.category for finding in result.findings}
        self.assertIn("userinfo_present", categories)
        self.assertIn("unusual_port", categories)

