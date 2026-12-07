"""Versioned deterministic scoring over observed scanner evidence only."""

from dataclasses import dataclass

from app.config import Settings, get_settings
from app.schemas.analysis import EvidenceFinding, ScoringMetadata

SCORER_VERSION = "evidence-scorer-v2"
SCORING_METHOD = "sum-highest-points-per-observed-category-capped-at-100"
AI_SOURCES = {"groq_interpretation", "gemini_interpretation"}


@dataclass
class RiskAssessment:
    risk_score: int | None
    risk_level: str
    classification: str
    confidence_level: str
    confidence_rationale: str
    confidence_notes: list[str]
    scoring_metadata: ScoringMetadata


def _metadata(settings: Settings, *, categories: list[str], excluded: int, duplicates: int,
              inconclusive_reason: str | None, conflicts: list[str] | None = None) -> ScoringMetadata:
    return ScoringMetadata(
        ruleset_version=settings.risk_ruleset_version,
        scorer_version=SCORER_VERSION,
        method=SCORING_METHOD,
        score_cap=100,
        band_thresholds={
            "guarded_min": settings.risk_band_guarded_min,
            "medium_min": settings.risk_band_medium_min,
            "high_min": settings.risk_band_high_min,
            "critical_min": settings.risk_band_critical_min,
        },
        scored_categories=categories,
        excluded_finding_count=excluded,
        duplicate_category_count=duplicates,
        conflicting_categories=conflicts or [],
        inconclusive_reason=inconclusive_reason,
    )


def _inconclusive(settings: Settings, reason: str, *, excluded: int, conflicts: list[str] | None = None) -> RiskAssessment:
    detail = (
        "Conflicting deterministic signals prevent a numeric score; verify the content independently."
        if reason == "conflicting_signals" else
        "No sufficiently verified, score-bearing deterministic indicators were available; this is not a safe verdict."
    )
    confidence_note = "Confidence describes evidence breadth only and is not a calibrated threat probability."
    return RiskAssessment(
        risk_score=None,
        risk_level="inconclusive",
        classification="inconclusive",
        confidence_level="low",
        confidence_rationale=detail,
        confidence_notes=[confidence_note],
        scoring_metadata=_metadata(settings, categories=[], excluded=excluded, duplicates=0,
                                   inconclusive_reason=reason, conflicts=conflicts),
    )


def score_findings(findings: list[EvidenceFinding], settings: Settings | None = None,
                   analysis_type: str | None = None) -> RiskAssessment:
    """Score unique, observed, positive-weight scanner categories.

    AI candidates, unverified/not-available signals, zero-point informational
    findings, and conflicting signals never produce a numeric verdict.
    """
    settings = settings or get_settings()
    deterministic = [item for item in findings if item.provenance == "deterministic_scanner" and item.source not in AI_SOURCES]
    conflicts = sorted({item.category for item in deterministic if item.verification_status == "conflicting"})
    excluded_count = sum(
        1 for item in findings
        if item.provenance != "deterministic_scanner" or item.source in AI_SOURCES
        or item.verification_status != "observed" or item.points <= 0
    )
    if conflicts:
        return _inconclusive(settings, "conflicting_signals", excluded=excluded_count, conflicts=conflicts)

    scoreable = [item for item in deterministic if item.verification_status == "observed" and item.points > 0]
    by_category: dict[str, EvidenceFinding] = {}
    for finding in scoreable:
        previous = by_category.get(finding.category)
        if previous is None or finding.points > previous.points:
            by_category[finding.category] = finding
    if not by_category:
        return _inconclusive(settings, "insufficient_verified_evidence", excluded=excluded_count)

    duplicate_count = len(scoreable) - len(by_category)
    categories = sorted(by_category)
    score = min(100, sum(item.points for item in by_category.values()))
    if score >= settings.risk_band_critical_min:
        level = "critical"
        classification = "critical_risk_indicators"
    elif score >= settings.risk_band_high_min:
        level = "high"
        classification = "high_risk_indicators"
    elif score >= settings.risk_band_medium_min:
        level = "medium"
        classification = "suspicious_indicators"
    elif score >= settings.risk_band_guarded_min:
        level = "guarded"
        classification = "needs_review"
    else:
        level = "low"
        classification = "needs_review"

    # No empirical outcome dataset has calibrated this heuristic, so confidence
    # is capped at moderate and refers only to observed signal breadth.
    confidence = "moderate" if len(categories) >= 2 else "low"
    rationale = (
        f"The score sums the highest deterministic point value for each of {len(categories)} distinct observed categories, "
        "then caps the total at 100. It is a provisional indicator score, not a probability or proof of maliciousness."
    )
    notes = ["Confidence reflects evidence breadth only; no empirical calibration dataset is applied."]
    if analysis_type:
        notes.append(f"The same ruleset and band thresholds apply to {analysis_type} reports.")
    return RiskAssessment(
        risk_score=score,
        risk_level=level,
        classification=classification,
        confidence_level=confidence,
        confidence_rationale=rationale,
        confidence_notes=notes,
        scoring_metadata=_metadata(settings, categories=categories, excluded=excluded_count,
                                   duplicates=duplicate_count, inconclusive_reason=None),
    )
