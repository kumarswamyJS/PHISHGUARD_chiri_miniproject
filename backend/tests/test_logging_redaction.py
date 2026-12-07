import io
import json
import logging
import unittest

from app.logging_config import JsonFormatter, RedactionFilter, redact


class LoggingRedactionTests(unittest.TestCase):
    def test_redacts_tokens_cookies_emails_and_urls(self):
        value = "Authorization: Bearer abc123 Cookie: session=secret user@example.com https://evil.example/a?q=token"
        result = redact(value)
        for secret in ("abc123", "session=secret", "user@example.com", "https://evil.example"):
            self.assertNotIn(secret, result)

    def test_formatter_emits_structured_allowlisted_fields(self):
        record = logging.LogRecord("test", logging.INFO, "", 0, "request_complete", (), None)
        record.request_id = "req-123"
        record.route = "/api/v1/history/{id}"
        record.cookie = "must-not-be-included"
        rendered = JsonFormatter().format(record)
        parsed = json.loads(rendered)
        self.assertEqual(parsed["request_id"], "req-123")
        self.assertNotIn("cookie", parsed)

    def test_filter_removes_exception_details(self):
        stream = io.StringIO()
        handler = logging.StreamHandler(stream)
        handler.addFilter(RedactionFilter())
        handler.setFormatter(JsonFormatter())
        logger = logging.getLogger("redaction-test")
        logger.handlers[:] = [handler]
        logger.propagate = False
        try:
            raise RuntimeError("private email body should not leak")
        except RuntimeError:
            logger.exception("private email body should not leak")
        logger.info("prompt text and image output must never be logged")
        output = stream.getvalue()
        self.assertNotIn("private email body", output)
        self.assertNotIn("prompt text", output)
        self.assertNotIn("Traceback", output)

