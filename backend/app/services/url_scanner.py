"""Passive URL structure scanner. This module never performs network I/O."""

import ipaddress
from dataclasses import dataclass
from urllib.parse import urlsplit, unquote

from app.schemas.analysis import EvidenceFinding


@dataclass
class URLScanResult:
    findings: list[EvidenceFinding]
    limitations: list[str]
    normalized_scheme: str
    is_parseable: bool = True


SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rb.gy", "cutt.ly", "rebrand.ly", "shorturl.at", "lnkd.in",
}
BRAND_DOMAINS = {
    "paypal": ("paypal.com",), "google": ("google.com", "google.co.uk"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com"),
    "apple": ("apple.com", "icloud.com"), "amazon": ("amazon.com", "amazon.co.uk"),
    "youtube": ("youtube.com", "youtu.be"), "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com"), "instagram": ("instagram.com",),
    "bank": (),
}
SUSPICIOUS_QUERY_KEYS = {
    "redirect", "redirect_uri", "return", "return_url", "continue", "next", "destination",
    "password", "passwd", "credential", "token", "session", "auth", "login",
}


def _finding(category: str, description: str, severity: str, points: int, observed: str | None = None) -> EvidenceFinding:
    return EvidenceFinding(
        category=category,
        description=description,
        severity=severity,
        source="url_scanner",
        observed_value=observed,
        verification_status="observed",
        points=points,
    )


def scan_url(value: str) -> URLScanResult:
    """Inspect syntax and hostname only; submitted targets are never opened."""
    parsed = urlsplit(value.strip())
    hostname = (parsed.hostname or "").rstrip(".").lower()
    scheme = parsed.scheme.lower()
    findings: list[EvidenceFinding] = []

    if scheme == "http":
        findings.append(_finding("unencrypted_scheme", "The link uses HTTP, so transport encryption is not indicated by the URL.", "low", 8, "http"))

    try:
        ipaddress.ip_address(hostname)
        findings.append(_finding("ip_literal_host", "The hostname is an IP address rather than a conventional domain name.", "medium", 25))
    except ValueError:
        pass

    ascii_host = hostname
    try:
        ascii_host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        pass
    if any(label.startswith("xn--") for label in ascii_host.split(".")) or (hostname != ascii_host):
        findings.append(_finding("internationalized_host", "The hostname uses internationalized or punycode characters; visual similarity cannot establish the owner.", "medium", 18))

    if parsed.username is not None or parsed.password is not None:
        findings.append(_finding("userinfo_present", "The URL contains user-information syntax before the hostname, which can disguise the destination.", "high", 28))

    labels = [label for label in ascii_host.split(".") if label]
    known_official = any(ascii_host == domain or ascii_host.endswith("." + domain) for domains in BRAND_DOMAINS.values() for domain in domains)
    deceptive_brand = False
    for brand, domains in BRAND_DOMAINS.items():
        if brand == "bank":
            continue
        if brand in labels[:-2] and not any(ascii_host == domain or ascii_host.endswith("." + domain) for domain in domains):
            deceptive_brand = True
            break
    if deceptive_brand and not known_official:
        findings.append(_finding("brand_in_subdomain", "A familiar service name appears in a subdomain, while the hostname does not match its common official domain.", "high", 28))
    elif len(labels) >= 6:
        findings.append(_finding("deep_subdomain", "The hostname contains many subdomain labels; this is a review signal, not proof of impersonation.", "low", 10))

    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is not None and port not in {80, 443}:
        findings.append(_finding("unusual_port", "The URL specifies a nonstandard web port.", "medium", 12, str(port)))

    if ascii_host in SHORTENERS:
        findings.append(_finding("link_shortener", "The hostname is a known link-shortening service; the final destination was not resolved.", "medium", 14))

    query_keys = {unquote(part.split("=", 1)[0]).lower() for part in parsed.query.split("&") if part}
    if query_keys & SUSPICIOUS_QUERY_KEYS:
        findings.append(_finding("sensitive_or_redirect_query", "The URL includes redirect, authentication, or credential-related query parameter names.", "medium", 14))

    if any(len(label) >= 28 and label.count("-") >= 3 for label in labels):
        findings.append(_finding("obfuscated_hostname_pattern", "A hostname label has a long, heavily hyphenated pattern that warrants manual review.", "low", 12))

    limitations = [
        "The submitted URL was parsed only; PHISHGUARD did not fetch it, follow redirects, inspect page content, or verify the live certificate.",
        "No reputation lookup was performed, so this result cannot establish that the destination is safe or malicious.",
    ]
    return URLScanResult(findings=findings, limitations=limitations, normalized_scheme=scheme)
