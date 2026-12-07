import unittest
from io import BytesIO
import zlib

from PIL import Image

from app.config import Settings
from app.services.screenshot_processor import ExtractionUnavailable, ScreenshotProcessor, ScreenshotValidationError
from app.services.report_builder import build_report


def png_bytes(size=(120, 80)):
    stream = BytesIO()
    Image.new("RGB", size, "white").save(stream, format="PNG")
    return stream.getvalue()


class ScreenshotProcessorTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings(_env_file=None, app_env="test", max_upload_bytes=1024 * 1024, max_text_chars=20000)

    def test_validates_image_and_returns_in_memory_ocr_qr_with_static_findings(self):
        secret = "Urgent: verify your password at https://paypal-login.example.test/path?token=qr-secret"
        processor = ScreenshotProcessor(self.settings, ocr_extractor=lambda _data: secret,
                                        qr_decoder=lambda _data: ["https://bit.ly/redirect?token=private-qr"])
        result = processor.process(png_bytes(), "image/png")
        self.assertEqual(result.mime_type, "image/png")
        self.assertEqual(result.extracted_text, secret)
        self.assertIn("https://bit.ly/redirect?token=private-qr", result.decoded_qr_contents)
        self.assertTrue(any(item.category == "urgency_pressure" for item in result.findings))
        self.assertTrue(any(item.source == "screenshot_qr_scanner" for item in result.findings))
        self.assertTrue(any(item.category == "qr_link_present" and item.points == 0 for item in result.findings))
        for finding in result.findings:
            self.assertNotIn("paypal-login", finding.description)
            self.assertNotIn("qr-secret", finding.description)

    def test_mime_magic_and_malformed_data_are_rejected(self):
        processor = ScreenshotProcessor(self.settings)
        with self.assertRaises(ScreenshotValidationError) as mismatch:
            processor.process(png_bytes(), "image/jpeg")
        self.assertEqual(mismatch.exception.status_code, 415)
        with self.assertRaises(ScreenshotValidationError) as malformed:
            processor.process(b"not an image", "image/png")
        self.assertEqual(malformed.exception.status_code, 415)
        with self.assertRaises(ScreenshotValidationError) as corrupt:
            processor.process(b"\x89PNG\r\n\x1a\ncorrupt", "image/png")
        self.assertEqual(corrupt.exception.status_code, 422)

    def test_upload_size_and_decompression_dimensions_are_bounded(self):
        processor = ScreenshotProcessor(self.settings)
        with self.assertRaises(ScreenshotValidationError) as too_big:
            processor.process(b"x" * (self.settings.max_upload_bytes + 1), "image/png")
        self.assertEqual(too_big.exception.status_code, 413)
        oversized_dimensions = bytearray(png_bytes())
        oversized_dimensions[16:20] = (5000).to_bytes(4, "big")
        oversized_dimensions[20:24] = (4000).to_bytes(4, "big")
        oversized_dimensions[29:33] = zlib.crc32(oversized_dimensions[12:29]).to_bytes(4, "big")
        with self.assertRaises(ScreenshotValidationError) as too_many_pixels:
            processor.process(bytes(oversized_dimensions), "image/png")
        self.assertEqual(too_many_pixels.exception.status_code, 413)

    def test_extractor_outputs_are_bounded_and_empty_is_inconclusive_material(self):
        processor = ScreenshotProcessor(self.settings, ocr_extractor=lambda _data: "A" * 25_000,
                                        qr_decoder=lambda _data: ["Q" * 6000] * 12)
        result = processor.process(png_bytes(), "image/png")
        self.assertEqual(len(result.extracted_text), self.settings.max_text_chars)
        self.assertEqual(len(result.decoded_qr_contents), 10)
        self.assertEqual(len(result.decoded_qr_contents[0]), 4096)

        empty = ScreenshotProcessor(self.settings, ocr_extractor=lambda _data: "", qr_decoder=lambda _data: []).process(png_bytes(), "image/png")
        self.assertFalse(empty.findings)
        self.assertTrue(any("No readable text" in item for item in empty.limitations))

    def test_missing_optional_decoders_are_reported_without_failing_scan(self):
        from unittest.mock import patch
        with patch("app.services.screenshot_processor._optional_ocr", side_effect=ExtractionUnavailable), \
             patch("app.services.screenshot_processor._optional_qr", side_effect=ExtractionUnavailable):
            result = ScreenshotProcessor(self.settings).process(png_bytes(), "image/png")
        self.assertFalse(result.findings)
        self.assertTrue(any("OCR extraction is unavailable" in item for item in result.limitations))
        self.assertTrue(any("QR decoding is unavailable" in item for item in result.limitations))
        report, _ = build_report("screenshot", result.findings, result.limitations)
        self.assertEqual(report.risk_level, "inconclusive")
        self.assertIsNone(report.risk_score)
