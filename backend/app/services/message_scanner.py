"""Deterministic message/email text scanner with no URL fetching."""

import re
from dataclasses import dataclass

from app.schemas.analysis import EvidenceFinding
from app.services.url_scanner import scan_url


URL_PATTERN = re.compile(
    r"(?i)(?:https?://|www\.)[^\s<>\"'()]+|(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}(?::\d+)?(?:/[^\s<>\"'()]*)?"
)
TRAILING_PUNCTUATION = ".,!?;:]}"
URGENCY_TERMS = ("urgent", "immediately", "within 24 hours", "act now", "final warning", "account suspended", "expires today")
CREDENTIAL_TERMS = ("password", "passcode", "one-time code", "verification code", "sign in", "verify your account", "login details")
PAYMENT_TERMS = ("wire transfer", "gift card", "crypto", "cryptocurrency", "payment", "invoice", "bank details", "send money", "refund")
HEADER_LINE = re.compile(r"(?im)^(from|to|subject|date|received|authentication-results|return-path):\s*.+$")


@dataclass
class MessageScanResult:
    findings: list[EvidenceFinding]
    limitations: list[str]
    suspicious_link_strings: list[str]


def _add(findings: list[EvidenceFinding], category: str, description: str, severity: str, points: int) -> None:
    if not any(item.category == category for item in findings):
        findings.append(EvidenceFinding(
            category=category,
            description=description,
            severity=severity,
            source="message_scanner",
            verification_status="observed",
            points=points,
        ))


def scan_message(text: str) -> MessageScanResult:
    findings: list[EvidenceFinding] = []
    lower = text.casefold()
    if any(term in lower for term in URGENCY_TERMS):
        _add(findings, "urgency_pressure", "The message uses urgency or time-pressure language.", "medium", 14)
    if any(term in lower for term in CREDENTIAL_TERMS):
        _add(findings, "credential_request_language", "The message refers to account access, credentials, or verification codes.", "medium", 16)
    if any(term in lower for term in PAYMENT_TERMS):
        _add(findings, "financial_request_language", "The message mentions payment, financial details, or value transfer.", "medium", 16)
    if re.search(r"(?i)\b(?:do not|don't|never)\s+(?:tell|contact|call|inform)\s+(?:anyone|your bank|support|the office)\b", text):
        _add(findings, "secrecy_instruction", "The message discourages independent verification or contacting others.", "high", 18)

    matches: list[str] = []
    for match in URL_PATTERN.finditer(text):
        candidate = match.group(0).rstrip(TRAILING_PUNCTUATION)
        if candidate:
            matches.append(candidate)

    suspicious_links: list[str] = []
    for index, candidate in enumerate(matches, 1):
        parse_candidate = "https://" + candidate if not candidate.lower().startswith(("http://", "https://")) else candidate
        scanned = scan_url(parse_candidate)
        if scanned.findings:
            suspicious_links.append(f"Embedded link {index} (content withheld)")
        for finding in scanned.findings:
            key = "embedded_" + finding.category
            if not any(item.category == key for item in findings):
                findings.append(EvidenceFinding(
                    category=key,
                    description="An embedded link shows this signal: " + finding.description,
                    severity=finding.severity,
                    source="embedded_url_scanner",
                    verification_status="observed",
                    points=finding.points,
                ))

    headers = HEADER_LINE.findall(text)
    if not headers:
        limitations = ["Raw email headers were not supplied; sender identity and SPF, DKIM, and DMARC results could not be assessed."]
    else:
        limitations = ["Header-like text was present but was not independently authenticated; sender identity and SPF, DKIM, and DMARC were not verified."]
    limitations.extend([
        "Message wording and links were evaluated with deterministic text heuristics only; intent and sender ownership remain unverified.",
        "Embedded URLs were inspected passively and were not opened or resolved.",
    ])
    return MessageScanResult(findings=findings, limitations=limitations, suspicious_link_strings=suspicious_links)
