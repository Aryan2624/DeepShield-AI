
import hashlib
import json

from app.services.risk_engine import calculate_risk
from app.database.alert_repository import create_alert


def _create_fingerprint(identity: dict) -> str:
    """Generate a deterministic fingerprint for alert deduplication."""

    return hashlib.sha256(
        json.dumps(
            identity,
            sort_keys=True,
            default=str,
        ).encode()
    ).hexdigest()


def record_detection(source: str, result: dict) -> dict:
    """
    Normalize a detector finding, calculate unified risk,
    and persist qualifying security alerts.
    """

    if not isinstance(result, dict):
        raise TypeError("result must be a dictionary")

    source = str(source).strip().lower()

    finding = dict(result)
    finding["source"] = source

    # =================================================
    # NIDS FINDING NORMALIZATION
    # =================================================

    if source == "nids":

        # Preserve an explicit detector decision.
        # Rule-based alerts do not provide this field,
        # so their presence is treated as a detection.
        if "is_attack" not in finding:
            finding["is_attack"] = True

        finding["attack_type"] = (
            finding.get("attack_type")
            or finding.get("category")
            or finding.get("prediction")
            or finding.get("alert_type")
            or "Network intrusion"
        )

        finding["description"] = (
            finding.get("description")
            or finding.get("message")
        )

        # Rule-based detection uses severity.
        # Do not manufacture an ML confidence value.

    # =================================================
    # UEBA FINDING NORMALIZATION
    # =================================================

    elif source == "ueba":

        finding["detected"] = (
            finding.get("detected") is True
        )

        finding["category"] = (
            finding.get("category")
            or finding.get("anomaly_type")
            or "User behavior anomaly"
        )

        finding["risk_score"] = finding.get(
            "risk_score",
            0,
        )

        finding["description"] = (
            finding.get("description")
            or finding.get("reasons")
            or "Unusual user behavior detected."
        )

    # =================================================
    # UNIFIED RISK CALCULATION
    # =================================================

    risk_event = calculate_risk([finding])

    # =================================================
    # ALERT PERSISTENCE
    # =================================================

    if risk_event["threat_detected"]:

        fingerprint = None

        # ---------------------------------------------
        # NIDS DEDUPLICATION
        # ---------------------------------------------

        if source == "nids":

            identity = {
                "source": source,
                "attack_type": finding["attack_type"],
                "src_ip": (
                    finding.get("src_ip")
                    or finding.get("source_ip")
                ),
                "dst_ip": finding.get("dst_ip"),
                "src_port": finding.get("src_port"),
                "dst_port": finding.get("dst_port"),
                "protocol": finding.get("protocol"),
                "timestamp": finding.get("timestamp"),
                "evidence": finding.get("evidence"),
            }

            fingerprint = _create_fingerprint(identity)

        # ---------------------------------------------
        # NETWORK ANOMALY DEDUPLICATION
        # ---------------------------------------------

        elif source == "anomaly":

            identity = {
                "source": "anomaly",
                "src_ip": (
                    finding.get("src_ip")
                    or finding.get("source_ip")
                ),
                "dst_ip": finding.get("dst_ip"),
                "src_port": finding.get("src_port"),
                "dst_port": finding.get("dst_port"),
                "protocol": finding.get("protocol"),
                "timestamp": finding.get("timestamp"),
                "first_seen": finding.get("first_seen"),
                "last_seen": finding.get("last_seen"),
            }

            fingerprint = _create_fingerprint(identity)

        # ---------------------------------------------
        # UEBA DEDUPLICATION
        # ---------------------------------------------

        elif source == "ueba":

            identity = {
                "source": "ueba",
                "user_id": finding.get("user_id"),
                "event_id": finding.get("event_id"),
                "event_type": finding.get("event_type"),
                "timestamp": finding.get("timestamp"),
                "rules_triggered": finding.get(
                    "rules_triggered"
                ),
                "device_id": finding.get("device_id"),
                "source_ip": (
                    finding.get("source_ip")
                    or finding.get("src_ip")
                ),
            }

            fingerprint = _create_fingerprint(identity)

        # ---------------------------------------------
        # SAVE ALERT
        # ---------------------------------------------

        saved_alert = create_alert(
            risk_event,
            source_fingerprint=fingerprint,
        )

        risk_event["event_id"] = saved_alert["event_id"]
        risk_event["alert_id"] = saved_alert["id"]

    return risk_event
