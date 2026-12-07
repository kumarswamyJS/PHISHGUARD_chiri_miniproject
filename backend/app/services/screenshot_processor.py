"""Validate and inspect screenshot bytes in memory, without opening embedded links."""

from dataclasses import dataclass
from io import BytesIO
from typing import Callable

from PIL import Image, UnidentifiedImageError

from app.config import Settings, get_settings
from app.schemas.analysis import EvidenceFinding
from app.services.message_scanner import URL_PATTERN, scan_message

ALLOWED_MIME = {"image/png": "PNG", "image/jpeg": "JPEG", "image/webp": "WEBP"}
MAX_IMAGE_PIXELS = 16_000_000
MAX_IMAGE_DIMENSION = 10_000
MAX_QR_CODES = 10
MAX_QR_TEXT_CHARS = 4096
MAX_DECODE_DIMENSION = 2600


class ScreenshotValidationError(Exception):
    def __init__(self, status_code: int, detail: str):
        self.status_code = status_code
        self.detail = detail
        super().__init__(detail)


class ExtractionUnavailable(Exception):
    """Optional extraction support is missing or failed safely."""


@dataclass
class ScreenshotScan:
    findings: list[EvidenceFinding]
    limitations: list[str]
    extracted_text: str
    decoded_qr_contents: list[str]
    mime_type: str
    width: int
    height: int


def _magic_mime(data: bytes) -> str | None:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def _small_rgb(data: bytes) -> Image.Image:
    with Image.open(BytesIO(data)) as source:
        source.load()
        image = source.convert("RGB")
        image.thumbnail((MAX_DECODE_DIMENSION, MAX_DECODE_DIMENSION))
        return image


def _optional_ocr(data: bytes) -> str:
    try:
        import pytesseract
    except Exception:
        raise ExtractionUnavailable from None
    try:
        image = _small_rgb(data)
        try:
            return pytesseract.image_to_string(image, timeout=4)
        finally:
            image.close()
    except Exception:
        # The OCR package and its Tesseract binary are optional deployment extras.
        raise ExtractionUnavailable from None


def _optional_qr(data: bytes) -> list[str]:
    try:
        from pyzbar.pyzbar import decode
    except Exception:
        raise ExtractionUnavailable from None
    try:
        image = _small_rgb(data)
        try:
            decoded = decode(image)
            output = []
            for item in decoded[:MAX_QR_CODES]:
                raw = item.data
                output.append(raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw))
            return output
        finally:
            image.close()
    except Exception:
        # pyzbar and its native zbar library are optional deployment extras.
        raise ExtractionUnavailable from None


def _normalize_extracted_text(value: object, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    cleaned = "".join(char for char in value if char in "\n\r\t" or ord(char) >= 32)
    return cleaned[:limit]


def _normalize_qr_values(value: object) -> list[str]:
    if not isinstance(value, (list, tuple)):
        return []
    results: list[str] = []
    for entry in value[:MAX_QR_CODES]:
        if isinstance(entry, bytes):
            entry = entry.decode("utf-8", errors="replace")
        if isinstance(entry, str) and entry.strip():
            results.append(entry[:MAX_QR_TEXT_CHARS])
    return results


class ScreenshotProcessor:
    """Image validation plus optional, injectable in-memory OCR and QR extractors."""

    def __init__(self, settings: Settings | None = None, *, ocr_extractor: Callable[[bytes], str] | None = None,
                 qr_decoder: Callable[[bytes], list[str]] | None = None):
        self.settings = settings or get_settings()
        self.ocr_extractor = ocr_extractor
        self.qr_decoder = qr_decoder

    def process(self, data: bytes, declared_mime: str | None) -> ScreenshotScan:
        if len(data) > self.settings.max_upload_bytes:
            raise ScreenshotValidationError(413, "Screenshot exceeds the upload size limit.")
        if not data:
            raise ScreenshotValidationError(422, "Screenshot file is empty or invalid.")
        mime = _magic_mime(data)
        declared = (declared_mime or "").split(";", 1)[0].strip().lower()
        if mime not in ALLOWED_MIME or declared not in ALLOWED_MIME or declared != mime:
            raise ScreenshotValidationError(415, "Upload a valid PNG, JPEG, or WEBP image.")

        try:
            with Image.open(BytesIO(data)) as image:
                if image.format != ALLOWED_MIME[mime]:
                    raise ScreenshotValidationError(415, "Image content does not match its declared type.")
                width, height = image.size
                if (width <= 0 or height <= 0 or width > MAX_IMAGE_DIMENSION or height > MAX_IMAGE_DIMENSION
                        or width * height > MAX_IMAGE_PIXELS or getattr(image, "n_frames", 1) != 1):
                    raise ScreenshotValidationError(413, "Screenshot dimensions exceed the processing limit.")
                image.verify()
            # Force a complete decode after structural verification to reject truncation/corruption.
            with Image.open(BytesIO(data)) as image:
                image.load()
        except ScreenshotValidationError:
            raise
        except (UnidentifiedImageError, OSError, ValueError, SyntaxError, Image.DecompressionBombError):
            raise ScreenshotValidationError(422, "Screenshot file is malformed or cannot be decoded.") from None

        limitations: list[str] = []
        ocr_available = True
        try:
            ocr_raw = (self.ocr_extractor or _optional_ocr)(data)
            extracted = _normalize_extracted_text(ocr_raw, self.settings.max_text_chars)
            if isinstance(ocr_raw, str) and len(ocr_raw) > self.settings.max_text_chars:
                limitations.append("Extracted text was truncated to the configured character limit.")
        except ExtractionUnavailable:
            ocr_available = False
            extracted = ""
            limitations.append("OCR extraction is unavailable; install and configure the optional OCR support or review the image manually.")
        except Exception:
            extracted = ""
            limitations.append("Text extraction was unavailable; review the image manually.")
        if ocr_available and not extracted:
            limitations.append("No readable text was extracted; this does not establish that the screenshot is safe.")

        try:
            qr_raw = (self.qr_decoder or _optional_qr)(data)
            qr_contents = _normalize_qr_values(qr_raw)
        except ExtractionUnavailable:
            qr_contents = []
            limitations.append("QR decoding is unavailable; install and configure the optional QR support or inspect any QR code manually without opening it.")
        except Exception:
            qr_contents = []
            limitations.append("QR decoding failed; inspect any QR code manually without opening it.")

        findings: list[EvidenceFinding] = []
        if extracted:
            scanned = scan_message(extracted)
            findings.extend(item.model_copy(update={"source": "screenshot_ocr_scanner"}) for item in scanned.findings)
        for payload in qr_contents:
            # QR data is only parsed as text. No payload is opened, fetched, or executed.
            scanned = scan_message(payload)
            findings.extend(item.model_copy(update={"source": "screenshot_qr_scanner"}) for item in scanned.findings)
            if URL_PATTERN.search(payload):
                findings.append(EvidenceFinding(
                    category="qr_link_present",
                    description="A decoded QR code contains link-like text; its destination was not opened or verified.",
                    severity="info",
                    source="screenshot_qr_scanner",
                    verification_status="observed",
                    points=0,
                ))
        unique: dict[tuple[str, str], EvidenceFinding] = {}
        for item in findings:
            key = (item.category, item.source)
            if key not in unique:
                unique[key] = item
        limitations.extend([
            "Screenshot content and decoded QR payloads are untrusted; PHISHGUARD did not open or execute any content.",
            "Visual branding or similarity cannot verify the identity or authenticity of a service.",
        ])
        return ScreenshotScan(
            findings=list(unique.values()), limitations=limitations, extracted_text=extracted,
            decoded_qr_contents=qr_contents, mime_type=mime, width=width, height=height,
        )
