
import ipaddress
from datetime import datetime, timezone
from typing import Any


SUPPORTED_SOURCES = {
    "url",
    "phishing",
    "nids",
    "anomaly",
    "ueba",
}

# Policy-based representative scores, NOT ML confidence probabilities.
NIDS_SEVERITY_SCORES = {
    "LOW": 35,
    "MEDIUM": 55,
    "HIGH": 75,
    "CRITICAL": 95,
}

# Anomaly alerts indicate unusual behaviour, not confirmed attacks.
ANOMALY_POLICY_SCORE = 65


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


def normalize_ip(value: Any) -> str | None:
    if value is None:
        return None

    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except (ValueError, TypeError):
        return None


def normalize_finding(finding: dict[str, Any]) -> dict[str, Any]:

    source = str(finding.get("source", "")).lower()

    if source not in SUPPORTED_SOURCES:
        raise ValueError(
            f"Unsupported detection source: {source}"
        )

    evidence = finding.get("evidence", {})

    if not isinstance(evidence, dict):
        evidence = {}

    score_basis = "detector_score"

    # =================================================
    # URL DETECTION
    # =================================================

    if source == "url":

        detected = finding.get("status") == "THREAT"
        raw_score = finding.get("risk_score", 0)
        category = finding.get("threat_type") or "URL threat"

    # =================================================
    # PHISHING DETECTION
    # =================================================

    elif source == "phishing":

        detected = finding.get("status") == "THREAT"
        raw_score = finding.get("risk_score", 0)
        category = "Phishing message"

    # =================================================
    # NETWORK ANOMALY DETECTION
    # =================================================

    elif source == "anomaly":

        detected = finding.get("is_anomaly") is True

        raw_score = (
            ANOMALY_POLICY_SCORE
            if detected
            else 0
        )

        category = (
            finding.get("category")
            or "Unusual network flow"
        )

        score_basis = "anomaly_policy"

    # =================================================
    # UEBA DETECTION
    # =================================================

    elif source == "ueba":

        detected = finding.get("detected") is True

        raw_score = (
            finding.get("risk_score", 0)
            if detected
            else 0
        )

        category = (
            finding.get("category")
            or finding.get("anomaly_type")
            or "User behavior anomaly"
        )

        score_basis = "ueba_policy"

    # =================================================
    # NETWORK INTRUSION DETECTION
    # =================================================

    else:

        category = (
            finding.get("attack_type")
            or finding.get("category")
            or finding.get("prediction")
            or "Network intrusion"
        )

        if finding.get("is_attack") is True:

            detected = True

            if finding.get("confidence") is not None:

                raw_score = (
                    float(finding["confidence"]) * 100
                )

                score_basis = "ml_confidence"

            else:

                severity = str(
                    finding.get("severity", "")
                ).upper()

                if severity not in NIDS_SEVERITY_SCORES:
                    raise ValueError(
                        "NIDS ML finding requires confidence "
                        "or a recognized severity."
                    )

                raw_score = NIDS_SEVERITY_SCORES[severity]
                score_basis = "severity_policy"

        elif finding.get("is_attack") is False:

            detected = False
            raw_score = 0

        elif finding.get("attack_type"):

            severity = str(
                finding.get("severity", "")
            ).upper()

            if severity not in NIDS_SEVERITY_SCORES:
                raise ValueError(
                    "Rule-based NIDS alert requires "
                    "a recognized severity."
                )

            detected = True
            raw_score = NIDS_SEVERITY_SCORES[severity]
            score_basis = "severity_policy"

        else:

            raise ValueError(
                "NIDS finding must contain is_attack "
                "or attack_type."
            )

    # =================================================
    # SCORE VALIDATION
    # =================================================

    try:

        score = int(round(float(raw_score)))

    except (TypeError, ValueError):

        raise ValueError(
            f"Invalid risk score from {source} detector."
        )

    score = max(0, min(100, score))

    signals = finding.get("security_signals", [])

    if not isinstance(signals, list):
        signals = []

    normalized = {
        "source": source,
        "detected": detected,
        "source_score": score,
        "score_basis": score_basis,
        "category": str(category),
        "signals": [
            str(signal)
            for signal in signals
        ],
    }

    # =================================================
    # NETWORK FINDING DETAILS
    # =================================================

    if source in {"nids", "anomaly"}:

        src_ip = normalize_ip(
            finding.get("src_ip")
            or finding.get("source_ip")
        )

        dst_ip = normalize_ip(
            finding.get("dst_ip")
        )

        if src_ip:
            normalized["src_ip"] = src_ip

        if dst_ip:
            normalized["dst_ip"] = dst_ip

        for field in (
            "src_port",
            "dst_port",
            "protocol",
            "anomaly_score",
            "decision_score",
            "threshold",
        ):

            if finding.get(field) is not None:
                normalized[field] = finding[field]

        if finding.get("severity"):

            normalized["original_severity"] = str(
                finding["severity"]
            ).upper()

        if finding.get("description"):

            normalized["description"] = str(
                finding["description"]
            )

        if evidence:
            normalized["evidence"] = evidence

        if finding.get("timestamp"):

            normalized["original_timestamp"] = str(
                finding["timestamp"]
            )

    # =================================================
    # UEBA FINDING DETAILS
    # =================================================

    elif source == "ueba":

        # Preserve user identity and behavioral evidence.
        user_id = finding.get("user_id")

        if user_id is not None:
            normalized["user_id"] = str(user_id)

        for field in (
            "event_id",
            "event_type",
            "device_id",
            "country",
            "resource",
            "bytes_transferred",
            "source_ip",
            "rules_triggered",
            "timestamp",
            "severity",
        ):

            value = finding.get(field)

            if value is not None:
                normalized[field] = str(value) if field in {
                    "event_id",
                    "event_type",
                    "device_id",
                    "country",
                    "resource",
                    "source_ip",
                    "rules_triggered",
                    "timestamp",
                    "severity",
                } else value

        if finding.get("reasons"):

            normalized["description"] = str(
                finding["reasons"]
            )

        if finding.get("description"):

            normalized["description"] = str(
                finding["description"]
            )

        if evidence:
            normalized["evidence"] = evidence

    return normalized


# =====================================================
# UNIFIED RISK ENGINE
# =====================================================

def calculate_risk(
    findings: list[dict[str, Any]]
) -> dict[str, Any]:

    if not findings:
        raise ValueError(
            "At least one security finding is required."
        )

    normalized = [
        normalize_finding(item)
        for item in findings
    ]

    detected = [
        item
        for item in normalized
        if item["detected"]
    ]

    base_score = max(
        (
            item["source_score"]
            for item in normalized
        ),
        default=0,
    )

    detected_sources = {
        item["source"]
        for item in detected
    }

    corroboration_bonus = (
        10
        if len(detected_sources) >= 2
        else 0
    )

    risk_score = min(
        100,
        base_score + corroboration_bonus,
    )

    severity = get_severity(risk_score)

    reasons = []

    for item in detected:

        if item["source"] == "anomaly":

            reasons.append(
                "ANOMALY detector identified unusual network "
                "behaviour; this is not confirmation of "
                "a malicious attack."
            )

        elif item["source"] == "ueba":

            reasons.append(
                "UEBA detector identified unusual user "
                "behaviour: "
                f"{item['category']} "
                f"(source score: {item['source_score']}/100; "
                f"basis: {item['score_basis']})."
            )

        else:

            reasons.append(
                f"{item['source'].upper()} detector identified "
                f"{item['category']} (source score: "
                f"{item['source_score']}/100; "
                f"basis: {item['score_basis']})."
            )

        reasons.extend(item["signals"])

    if corroboration_bonus:

        reasons.append(
            "Multiple independent detector sources "
            "reported threats."
        )

    if not reasons:

        reasons.append(
            "No detector reported a confirmed threat."
        )

    return {
        "event_id": None,
        "timestamp": datetime.now(
            timezone.utc
        ).isoformat(),
        "risk_score": risk_score,
        "severity": severity,
        "threat_detected": bool(detected),
        "detectors_triggered": sorted(
            detected_sources
        ),
        "corroboration_bonus": corroboration_bonus,
        "reasons": list(dict.fromkeys(reasons)),
        "findings": normalized,
        "score_note": (
            "Policy-based SOC risk score, not a calibrated "
            "probability or measured model accuracy. "
            "NIDS severity scores are policy mappings. "
            "Anomaly and UEBA scores are not probabilities."
        ),
    }
