
from pathlib import Path

import pandas as pd

from ml.ueba.ueba_detector import UBEADetector
from app.services.risk_integration import record_detection


# =====================================================
# CONFIGURATION
# =====================================================

BASE_DIR = Path(__file__).resolve().parents[2]

BASELINE_DATASET = (
    BASE_DIR
    / "datasets"
    / "ueba"
    / "synthetic_auth_events.csv"
)

REQUIRED_EVENT_FIELDS = {
    "event_id",
    "user_id",
    "timestamp",
    "event_type",
    "success",
    "source_ip",
    "country",
    "device_id",
    "resource",
    "bytes_transferred",
}

# Shared detector instance for the running application.
_detector = UBEADetector()


# =====================================================
# DETECTOR STATUS
# =====================================================

def get_ueba_status() -> dict:
    """
    Return the current UEBA detector status.
    """

    return {
        "trained": _detector.is_fitted,
        "users_learned": len(_detector.user_profiles),
        "training_dataset": str(BASELINE_DATASET),
        "detector_type": "Rule-based UEBA",
    }


# =====================================================
# TRAINING
# =====================================================

def train_ueba_detector(force: bool = False) -> dict:
    """
    Train UEBA using baseline events only.

    The detector's fit() method independently filters
    for split == 'baseline'.
    """

    if _detector.is_fitted and not force:
        return {
            "success": True,
            "message": "UEBA detector is already trained.",
            "data": get_ueba_status(),
        }

    if not BASELINE_DATASET.exists():
        raise FileNotFoundError(
            f"UEBA dataset not found: {BASELINE_DATASET}"
        )

    dataset = pd.read_csv(BASELINE_DATASET)

    if "split" not in dataset.columns:
        raise ValueError(
            "Training dataset must contain a split column."
        )

    baseline = dataset[
        dataset["split"].astype(str).str.lower() == "baseline"
    ].copy()

    if baseline.empty:
        raise ValueError(
            "No baseline events available for UEBA training."
        )

    # Train only on baseline events.
    _detector.fit(baseline)

    return {
        "success": True,
        "message": "UEBA detector trained successfully.",
        "data": {
            "trained": True,
            "baseline_events": len(baseline),
            "users_learned": len(_detector.user_profiles),
        },
    }


# =====================================================
# EVENT VALIDATION
# =====================================================

def _prepare_incoming_events(events: list[dict]) -> pd.DataFrame:
    """
    Validate and prepare incoming authentication events.
    """

    if not isinstance(events, list) or not events:
        raise ValueError(
            "Provide a non-empty list of authentication events."
        )

    if len(events) > 10000:
        raise ValueError(
            "A maximum of 10000 events can be analyzed per request."
        )

    if not all(isinstance(event, dict) for event in events):
        raise ValueError(
            "Every event must be a JSON object."
        )

    df = pd.DataFrame(events)

    missing = REQUIRED_EVENT_FIELDS - set(df.columns)

    if missing:
        raise ValueError(
            f"Missing required event fields: {sorted(missing)}"
        )

    if df["event_id"].isna().any():
        raise ValueError("event_id cannot be empty.")

    if df["user_id"].isna().any():
        raise ValueError("user_id cannot be empty.")

    if df["timestamp"].isna().any():
        raise ValueError("timestamp cannot be empty.")

    # Validate success values.
    df["success"] = pd.to_numeric(
        df["success"],
        errors="coerce",
    )

    if df["success"].isna().any():
        raise ValueError(
            "success must contain numeric values 0 or 1."
        )

    if not df["success"].isin([0, 1]).all():
        raise ValueError(
            "success must contain only 0 or 1."
        )

    # Validate transferred bytes.
    df["bytes_transferred"] = pd.to_numeric(
        df["bytes_transferred"],
        errors="coerce",
    )

    if df["bytes_transferred"].isna().any():
        raise ValueError(
            "bytes_transferred must contain valid numeric values."
        )

    if (df["bytes_transferred"] < 0).any():
        raise ValueError(
            "bytes_transferred cannot be negative."
        )

    # Normalize fields used by the detector.
    for column in [
        "event_id",
        "user_id",
        "event_type",
        "source_ip",
        "country",
        "device_id",
        "resource",
    ]:
        df[column] = df[column].fillna("").astype(str)

    # Incoming events are inference data, not training data.
    df["split"] = "inference"

    # Never use incoming ground-truth labels for detection.
    df = df.drop(
        columns=["is_anomaly", "anomaly_type"],
        errors="ignore",
    )

    return df


# =====================================================
# DETECTION
# =====================================================

def analyze_ueba_events(events: list[dict]) -> dict:
    """
    Analyze authentication events and forward detections
    to the Unified Risk Engine.
    """

    if not _detector.is_fitted:
        train_ueba_detector()

    incoming_df = _prepare_incoming_events(events)

    # Run UEBA detection.
    results = _detector.detect(incoming_df)

    detection_results = []
    detected_count = 0
    alert_count = 0

    for _, row in results.iterrows():

        detected = bool(row["detected"])

        event_result = {
            "event_id": str(row["event_id"]),
            "user_id": str(row["user_id"]),
            "timestamp": row["timestamp"].isoformat(),
            "event_type": str(row["event_type"]),
            "source_ip": str(row["source_ip"]),
            "country": str(row["country"]),
            "device_id": str(row["device_id"]),
            "resource": str(row["resource"]),
            "bytes_transferred": int(row["bytes_transferred"]),
            "detected": detected,
            "rules_triggered": str(row["rules_triggered"]),
            "reasons": str(row["reasons"]),
            "risk_score": int(row["risk_score"]),
            "severity": str(row["severity"]),
        }

        risk_event = None

        if detected:
            detected_count += 1

            # Forward this finding to the unified risk engine.
            risk_event = record_detection(
                "ueba",
                event_result,
            )

            if risk_event.get("alert_id") is not None:
                alert_count += 1

        detection_results.append({
            "event": event_result,
            "risk": risk_event,
        })

    return {
        "success": True,
        "message": "UEBA analysis completed.",
        "data": {
            "total_events": len(results),
            "detected_events": detected_count,
            "alerts_persisted": alert_count,
            "results": detection_results,
        },
    }
