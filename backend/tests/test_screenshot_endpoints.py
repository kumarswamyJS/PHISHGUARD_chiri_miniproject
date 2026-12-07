import tempfile
import unittest
from io import BytesIO
from unittest.mock import patch

from fastapi import HTTPException
from PIL import Image
from starlette.datastructures import Headers, UploadFile

from app.api.v1 import analysis as analysis_api
from app.api.v1.auth import AuthenticatedSession
from app.config import Settings
from app.schemas.analysis import EvidenceFinding, ScreenshotTextRequest
from app.schemas.auth import User
from app.services.ai_providers import ProviderFailure, ProviderResult
from app.services.screenshot_processor import ScreenshotScan


def png_bytes():
    stream = BytesIO()
    Image.new("RGB", (20, 20), "white").save(stream, format="PNG")
    return stream.getvalue()


def upload(data: bytes, mime: str = "image/png") -> UploadFile:
    stream = tempfile.SpooledTemporaryFile(max_size=1024 * 1024)
    stream.write(data)
    stream.seek(0)
    return UploadFile(file=stream, filename="screenshot.png", headers=Headers({"content-type": mime}))


class FakeDatabase:
    def __init__(self): self.records = []
    def save_report(self, user_id, access_token, record):
        self.records.append((user_id, record))
        return record.id


class ScreenshotEndpointTests(unittest.TestCase):
    def setUp(self):
        self.settings = Settings(_env_file=None, app_env="test", max_upload_bytes=1024, max_text_chars=20000)
        self.database = FakeDatabase()
        self.session = AuthenticatedSession(User(id="screenshot-user", email="user@example.test", created_at=1), "session-jwt")

    def test_scan_returns_review_fields_and_persists_sanitized_report(self):
        extracted = "Urgent: verify password at https://private.example.test/?token=ocr-secret"
        qr_value = "https://bit.ly/private-qr?token=qr-secret"
        finding = EvidenceFinding(category="urgency_pressure", description="The message uses urgency or time-pressure language.", severity="medium", source="screenshot_ocr_scanner", points=14)
        processed = ScreenshotScan([finding], ["Visual branding or similarity cannot verify the identity or authenticity of a service."], extracted,
                                   [qr_value], "image/png", 20, 20)
        with patch.object(analysis_api, "ScreenshotProcessor") as processor, \
             patch.object(analysis_api.GeminiVisionProvider, "analyze_image", side_effect=ProviderFailure("unconfigured")):
            processor.return_value.process.return_value = processed
            response = analysis_api.analyze_screenshot_scan(upload(png_bytes()), self.session, self.database, self.settings)
        self.assertEqual(response.type, "screenshot")
        self.assertEqual(response.extracted_text, extracted)
        self.assertEqual(response.decoded_qr_contents, [qr_value])
        self.assertEqual(response.risk_score, 14)
        stored = str(self.database.records[0][1].model_dump())
        for secret in ("private.example.test", "ocr-secret", "private-qr", "qr-secret", extracted):
            self.assertNotIn(secret, stored)

    def test_vision_candidates_are_correlated_and_do_not_change_score(self):
        finding = EvidenceFinding(category="urgency_pressure", description="The message uses urgency or time-pressure language.", severity="medium", source="screenshot_ocr_scanner", points=14)
        processed = ScreenshotScan([finding], [], "Urgent account message", [], "image/png", 20, 20)
        model_result = ProviderResult("gemini", "vision-test", {"findings": [
            {"category": "urgency_pressure", "interpretation": "The screenshot wording looks urgent."},
            {"category": "fabricated_claim", "interpretation": "This is a confirmed phishing site."},
        ]})
        with patch.object(analysis_api, "ScreenshotProcessor") as processor, \
             patch.object(analysis_api.GeminiVisionProvider, "analyze_image", return_value=model_result):
            processor.return_value.process.return_value = processed
            response = analysis_api.analyze_screenshot_scan(upload(png_bytes()), self.session, self.database, self.settings)
        self.assertEqual(response.risk_score, 14)
        self.assertEqual(response.scanner_metadata["vision_candidates_accepted"], 1)
        self.assertEqual(response.scanner_metadata["vision_candidates_rejected"], 1)
        annotations = [item for item in response.evidence if item.source == "gemini_interpretation"]
        self.assertEqual(len(annotations), 1)
        self.assertEqual(annotations[0].points, 0)

    def test_scan_rejects_oversize_and_mismatched_upload_types(self):
        self.settings.max_upload_bytes = 12
        first_file = upload(png_bytes())
        with self.assertRaises(HTTPException) as too_large:
            analysis_api.analyze_screenshot_scan(first_file, self.session, self.database, self.settings)
        self.assertEqual(too_large.exception.status_code, 413)
        self.settings.max_upload_bytes = 1024
        with self.assertRaises(HTTPException) as mismatch:
            analysis_api.analyze_screenshot_scan(upload(png_bytes(), "image/jpeg"), self.session, self.database, self.settings)
        self.assertEqual(mismatch.exception.status_code, 415)

    def test_reviewed_text_uses_message_rules_and_does_not_persist_input(self):
        text = "Urgent: verify your password at https://private.example.test?token=review-secret"
        response = analysis_api.analyze_screenshot_text(ScreenshotTextRequest(text=text), self.session, self.database, self.settings)
        self.assertEqual(response.type, "screenshot")
        self.assertGreater(response.risk_score, 0)
        self.assertEqual(len(self.database.records), 1)
        stored = str(self.database.records[0][1].model_dump())
        for secret in ("private.example.test", "review-secret", text):
            self.assertNotIn(secret, stored)

    def test_reviewed_text_rejects_empty_oversized_and_config_limited_payloads(self):
        for raw in ("  ", "x" * 20_001):
            with self.assertRaises(ValueError):
                ScreenshotTextRequest(text=raw)
        self.settings.max_text_chars = 10
        with self.assertRaises(HTTPException) as too_long:
            analysis_api.analyze_screenshot_text(ScreenshotTextRequest(text="eleven chars"), self.session, self.database, self.settings)
        self.assertEqual(too_long.exception.status_code, 422)

    def test_screenshot_routes_remain_authenticated_and_csrf_protected(self):
        from app.api.v1.analysis import router
        routes = {route.path: route for route in router.routes}
        for path in ("/analyze/screenshot/scan", "/analyze/screenshot"):
            dependency_names = {dep.call.__name__ for dep in routes[path].dependant.dependencies}
            self.assertIn("current_session", dependency_names)
            self.assertIn("csrf_check", dependency_names)
