
import hashlib
import json

from app.services.risk_engine import calculate_risk
from app.database.alert_repository import create_alert


def _create_fingerprint(identity: dict) -> str:
    return hashlib.sha256(
        json.dumps(
            identity,
            sort_keys=True,
            default=str,
        ).encode()
    ).hexdigest()


def record_detection(source: str, result: dict) -> dict:
    finding = dict(result)
    finding["source"] = source

    if source == "nids":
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

    risk_event = calculate_risk([finding])

    if risk_event["threat_detected"]:
        fingerprint = None

        if source == "nids":
            identity = {
                "source": source,
                "attack_type": finding["attack_type"],
                "src_ip": finding.get("src_ip")
                or finding.get("source_ip"),
                "dst_ip": finding.get("dst_ip"),
                "timestamp": finding.get("timestamp"),
                "evidence": finding.get("evidence"),
            }
            fingerprint = _create_fingerprint(identity)

        elif source == "anomaly":
            identity = {
                "source": "anomaly",
                "src_ip": finding.get("src_ip")
                or finding.get("source_ip"),
                "dst_ip": finding.get("dst_ip"),
                "src_port": finding.get("src_port"),
                "dst_port": finding.get("dst_port"),
                "protocol": finding.get("protocol"),
                "timestamp": finding.get("timestamp"),
                "first_seen": finding.get("first_seen"),
                "last_seen": finding.get("last_seen"),
            }
            fingerprint = _create_fingerprint(identity)

        saved_alert = create_alert(
            risk_event,
            source_fingerprint=fingerprint,
        )

        risk_event["event_id"] = saved_alert["event_id"]
        risk_event["alert_id"] = saved_alert["id"]

    return risk_event
