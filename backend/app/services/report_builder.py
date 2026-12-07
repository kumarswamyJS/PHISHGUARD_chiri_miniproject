"""Build safe UI-compatible analysis reports and persistence projections."""

from datetime import datetime, timezone
import re
from uuid import uuid4

from app.config import Settings
from app.schemas.analysis import Analysis, Confidence, EvidenceFinding, ModelFindings
from app.schemas.history import HistorySummary, ReportRecord
from app.services.risk_scorer import SCORER_VERSION, score_findings

SCANNER_VERSIONS = {"url": "url-rules-v1", "message": "message-rules-v1", "screenshot": "screenshot-rules-v1"}
SAFE_LINK_LABEL = re.compile(r"Embedded link [1-9]\d* \(content withheld\)\Z")


def _safe_link_labels(values: list[str] | None) -> list[str]:
    if not values:
        return []
    return [value for value in values if isinstance(value, str) and SAFE_LINK_LABEL.fullmatch(value)]


def build_report(analysis_type: str, findings: list[EvidenceFinding], limitations: list[str], *, suspicious_link_strings: list[str] | None = None, candidate_findings: list[EvidenceFinding] | None = None, provider_metadata: dict | None = None, extracted_text: str | None = None, decoded_qr_contents: list[str] | None = None, settings: Settings | None = None) -> tuple[Analysis, ReportRecord]:
    deterministic_findings = findings
    candidate_findings = candidate_findings or []
    report_findings = deterministic_findings + candidate_findings
    assessment = score_findings(findings, settings=settings, analysis_type=analysis_type)
    now = int(datetime.now(timezone.utc).timestamp())
    analysis_id = str(uuid4())
    descriptions = [item.description for item in report_findings]
    if assessment.risk_level == "inconclusive":
        recommendation = "There is not enough evidence for a conclusion. Verify the sender or destination using a trusted channel before acting."
    else:
        recommendation = "Treat these indicators cautiously. Do not provide credentials or make payments through the message; verify independently through a known official route."
    if assessment.risk_level == "inconclusive":
        notice = "Available evidence is insufficient; this result is inconclusive, not a safe verdict."
    elif findings:
        notice = "Deterministic indicators are decision-support signals, not proof of maliciousness."
    else:
        notice = "No deterministic warning indicators were identified, but this passive analysis cannot establish that the content is safe."
    if assessment.risk_level == "inconclusive":
        findings_summary = (
            "Some input evidence was observed, but no verified score-bearing signal could support a numeric result."
            if deterministic_findings else
            "No score-bearing deterministic warning indicators were identified. Available evidence is insufficient for a safety conclusion."
        )
    else:
        findings_summary = (
            f"Observed {len(deterministic_findings)} deterministic indicator(s). These signals do not establish intent, ownership, or maliciousness."
        )
    report_limitations = list(limitations)
    if assessment.scoring_metadata.inconclusive_reason == "conflicting_signals":
        report_limitations.append("Conflicting deterministic evidence prevented a numeric result; verify independently.")
    elif assessment.risk_level == "inconclusive":
        report_limitations.append("Insufficient verified evidence produced an inconclusive result, not a safe verdict.")
    report = Analysis(
        analysis_id=analysis_id,
        type=analysis_type,
        classification=assessment.classification,
        risk_level=assessment.risk_level,
        model_version="deterministic-v1",
        model_id="phishguard-deterministic-rules",
        model_revision=SCANNER_VERSIONS[analysis_type],
        model_findings=ModelFindings(
            label="Deterministic indicators",
            notice=notice,
            summary=findings_summary,
            evidence=descriptions,
            recommended_action=recommendation,
        ),
        suspicious_link_strings=_safe_link_labels(suspicious_link_strings),
        extracted_text=extracted_text,
        decoded_qr_contents=decoded_qr_contents,
        created_at=now,
        schema_version=2,
        risk_score=assessment.risk_score,
        threats_found=[],  # No reputation source or active verification is used in Stage 4.
        red_flags=descriptions,
        evidence=report_findings,
        confidence=Confidence(level=assessment.confidence_level, rationale=assessment.confidence_rationale,
                              notes=assessment.confidence_notes),
        scoring_metadata=assessment.scoring_metadata,
        limitations=report_limitations,
        scanner_metadata={**(provider_metadata or {}), "scanner_version": SCANNER_VERSIONS[analysis_type],
                          "risk_scorer_version": SCORER_VERSION,
                          "risk_ruleset_version": assessment.scoring_metadata.ruleset_version},
        notice=notice,
    )

    # Construct a narrow persistence projection. In particular, do not persist
    # request data, extracted content, or even placeholder URL strings.
    persisted_report = ReportRecord(
        id=analysis_id,
        analysis_type=analysis_type,
        classification=report.classification,
        risk_level=report.risk_level,
        risk_score=report.risk_score,
        model_version=report.model_version,
        summary=HistorySummary(
            top_features=[item.description for item in deterministic_findings[:5]] or ["No deterministic warning indicators identified"],
            tactics_detected=[item.category for item in deterministic_findings[:8]],
        ),
        report_data={
            "analysis_id": report.analysis_id,
            "type": report.type,
            "classification": report.classification,
            "risk_level": report.risk_level,
            "risk_score": report.risk_score,
            "model_version": report.model_version,
            "model_id": report.model_id,
            "model_revision": report.model_revision,
            "model_findings": report.model_findings.model_dump(),
            "threats_found": report.threats_found,
            "red_flags": report.red_flags,
            "evidence": [item.model_dump() for item in report.evidence],
            "confidence": report.confidence.model_dump(),
            "scoring_metadata": report.scoring_metadata.model_dump(),
            "limitations": report.limitations,
            "scanner_metadata": report.scanner_metadata,
            "created_at": report.created_at,
            "schema_version": report.schema_version,
        },
        report_schema_version=2,
        created_at=now,
    )
    return report, persisted_report
