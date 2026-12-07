"""Strictly correlate untrusted provider candidates with scanner evidence."""

import re
from dataclasses import dataclass
from typing import Any

from app.schemas.analysis import EvidenceFinding

_SENSITIVE = re.compile(r"(?i)(?:https?://|www\.|\b[\w.+-]+@[\w.-]+\.[a-z]{2,}\b|\b(?:token|api[_ -]?key|password|secret)\s*[:=]\s*\S+)")
_ALLOWED = {"findings"}


@dataclass(frozen=True)
class ValidationResult:
    findings: list[EvidenceFinding]
    accepted: int
    rejected: int


def _echoes_input(output: str, raw_input: str) -> bool:
    normalized_output = " ".join(output.casefold().split())
    normalized_input = " ".join(raw_input.casefold().split())
    if _SENSITIVE.search(output):
        return True
    # Reject long copied spans, while allowing generic vocabulary to overlap.
    for start in range(0, max(0, len(normalized_input) - 31)):
        span = normalized_input[start:start + 32]
        if span in normalized_output:
            return True
    return False


def validate_candidates(payload: Any, deterministic_findings: list[EvidenceFinding], raw_input: str, *, provenance: str = "groq_interpretation") -> ValidationResult:
    """Accept only strict, category-correlated annotations; never trust model prose."""
    if provenance not in {"groq_interpretation", "gemini_interpretation"}:
        return ValidationResult([], 0, 1)
    if not isinstance(payload, dict) or set(payload) != _ALLOWED or not isinstance(payload.get("findings"), list):
        return ValidationResult([], 0, 1)
    deterministic = {item.category: item for item in deterministic_findings}
    accepted: list[EvidenceFinding] = []
    rejected = 0
    seen: set[str] = set()
    for item in payload["findings"]:
        if not isinstance(item, dict) or set(item) != {"category", "interpretation"}:
            rejected += 1
            continue
        category, interpretation = item.get("category"), item.get("interpretation")
        if (not isinstance(category, str) or category not in deterministic or category in seen
                or not isinstance(interpretation, str) or not interpretation.strip()
                or len(interpretation) > 240 or _echoes_input(interpretation, raw_input)):
            rejected += 1
            continue
        source = deterministic[category]
        # The model's prose is intentionally discarded; this fixed annotation cannot
        # invent evidence and carries no risk points or observed status.
        accepted.append(EvidenceFinding(
            category=category,
            description="AI interpretation correlated with this deterministic signal; it is unverified context.",
            severity=source.severity,
            source=provenance,
            verification_status="unverified",
            points=0,
        ))
        seen.add(category)
    return ValidationResult(accepted, len(accepted), rejected)
