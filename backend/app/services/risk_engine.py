
from datetime import datetime, timezone
from typing import Any


SUPPORTED_SOURCES = {"url", "phishing", "nids"}


def get_severity(score: int) -> str:
    if score <= 24:
        return "SAFE"
    if score <= 44:
        return "LOW"
    if score <= 64:
        return "MEDIUM"
    if score <= 84:
        return "HIGH"
    return "CRITICAL"


def normalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    source = str(finding.get("source", "")).lower()

    if source not in SUPPORTED_SOURCES:
        raise ValueError(f"Unsupported detection source: {source}")

    if source == "url":
        detected = finding.get("status") == "THREAT"
        raw_score = finding.get("risk_score", 0)
        category = finding.get("threat_type") or "URL threat"

    elif source == "phishing":
        detected = finding.get("status") == "THREAT"
        raw_score = finding.get("risk_score", 0)
        category = "Phishing message"

    else:
        detected = finding.get("is_attack") is True
        raw_score = (
            float(finding.get("confidence", 0)) * 100
            if detected else 0
        )
        category = finding.get("category") or finding.get(
            "prediction", "Network intrusion"
        )

    try:
        score = int(round(float(raw_score)))
    except (TypeError, ValueError):
        raise ValueError(f"Invalid risk score from {source} detector.")

    score = max(0, min(100, score))

    signals = finding.get("security_signals", [])
    if not isinstance(signals, list):
        signals = []

    return {
        "source": source,
        "detected": detected,
        "source_score": score,
        "category": str(category),
        "signals": [str(signal) for signal in signals],
    }


def calculate_risk(findings: list[dict[str, Any]]) -> dict[str, Any]:
    if not findings:
        raise ValueError("At least one security finding is required.")

    normalized = [normalize_finding(item) for item in findings]

    detected = [item for item in normalized if item["detected"]]

    # Use the highest individual detector score as the base.
    base_score = max(
        (item["source_score"] for item in normalized),
        default=0,
    )

    # Independent detector agreement adds a transparent corroboration bonus.
    detected_sources = {item["source"] for item in detected}
    corroboration_bonus = 10 if len(detected_sources) >= 2 else 0

    risk_score = min(100, base_score + corroboration_bonus)
    severity = get_severity(risk_score)

    reasons = []
    for item in detected:
        reasons.append(
            f"{item['source'].upper()} detector identified "
            f"{item['category']} (source score: "
            f"{item['source_score']}/100)."
        )
        reasons.extend(item["signals"])

    if corroboration_bonus:
        reasons.append(
            "Multiple independent detector sources reported threats."
        )

    if not reasons:
        reasons.append("No detector reported a confirmed threat.")

    return {
        "event_id": None,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "risk_score": risk_score,
        "severity": severity,
        "threat_detected": bool(detected),
        "detectors_triggered": sorted(detected_sources),
        "corroboration_bonus": corroboration_bonus,
        "reasons": list(dict.fromkeys(reasons)),
        "findings": normalized,
        "score_note": (
            "Policy-based SOC risk score, not a calibrated probability "
            "or measured model accuracy."
        ),
    }
