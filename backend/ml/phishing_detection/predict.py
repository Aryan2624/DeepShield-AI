"""
DeepShield AI - Phishing Message Detection Inference v2

Loads the final calibrated phishing-message model and provides a small,
framework-independent inference function for FastAPI and local testing.

Model labels:
    0 = LEGITIMATE
    1 = THREAT

Important:
    The training dataset uses a binary LEGITIMATE vs THREAT taxonomy. This
    module therefore does not claim to distinguish phishing from spam/fraud
    subtypes.
"""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path
from typing import Any

import joblib


MODEL_PATH = (
    Path(__file__).resolve().parents[1]
    / "saved_models"
    / "phishing_detector_v2_calibrated.joblib"
)

DECISION_THRESHOLD = 0.50


# ---------------------------------------------------------------------------
# Model loading
# ---------------------------------------------------------------------------

_model = None


def _load_model():
    global _model

    if _model is None:
        if not MODEL_PATH.exists():
            raise FileNotFoundError(
                f"Phishing model not found: {MODEL_PATH}"
            )

        _model = joblib.load(MODEL_PATH)

    return _model


# ---------------------------------------------------------------------------
# Text normalization
# ---------------------------------------------------------------------------


def normalize_text(value: object) -> str:
    """Apply the same basic normalization used during final training."""
    if value is None:
        return ""

    text = str(value)
    text = unicodedata.normalize("NFKC", text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


def build_message(subject: str | None, message: str) -> str:
    subject_text = normalize_text(subject)
    message_text = normalize_text(message)

    if not message_text:
        raise ValueError("Message content cannot be empty.")

    if subject_text:
        return f"Subject: {subject_text}\n\n{message_text}"

    return message_text


# ---------------------------------------------------------------------------
# Explainable security signals
# ---------------------------------------------------------------------------


def _count_matches(pattern: str, text: str) -> int:
    return len(re.findall(pattern, text, flags=re.IGNORECASE))


def build_security_signals(text: str, threat_probability: float) -> list[str]:
    """Generate transparent rule-based signals alongside the ML result."""
    signals: list[str] = []

    url_count = _count_matches(r"https?://[^\s]+|www\.[^\s]+", text)
    ip_url_count = _count_matches(
        r"https?://(?:[^/\s]+@)?(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?",
        text,
    )
    urgency_count = _count_matches(
        r"\b(urgent|immediately|action required|act now|as soon as possible|"
        r"within \d+ (?:hours?|minutes?)|expires?|deadline)\b",
        text,
    )
    credential_count = _count_matches(
        r"\b(password|passcode|otp|one[- ]time password|login|log in|"
        r"username|credential|verify your account|confirm your account)\b",
        text,
    )
    payment_count = _count_matches(
        r"\b(payment|invoice|refund|bank|wire transfer|credit card|debit card|"
        r"billing|transaction)\b",
        text,
    )
    link_shortener_count = _count_matches(
        r"\b(bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|ow\.ly)\b",
        text,
    )

    if url_count:
        signals.append(f"Message contains {url_count} web link(s).")

    if ip_url_count:
        signals.append("A link uses a raw IP address instead of a normal domain.")

    if link_shortener_count:
        signals.append("A URL-shortening service was detected.")

    if urgency_count:
        signals.append("Urgency or deadline language was detected.")

    if credential_count:
        signals.append("Credential or account-verification language was detected.")

    if payment_count:
        signals.append("Payment or financial language was detected.")

    if not signals:
        if threat_probability >= DECISION_THRESHOLD:
            signals.append(
                "The model detected a threat pattern from the combined message text."
            )
        else:
            signals.append(
                "No strong rule-based warning signal was detected; the AI decision "
                "is based on the combined message-text pattern."
            )

    return signals


# ---------------------------------------------------------------------------
# Risk mapping
# ---------------------------------------------------------------------------


def get_risk_level(risk_score: int) -> str:
    if risk_score <= 24:
        return "SAFE"
    if risk_score <= 44:
        return "LOW"
    if risk_score <= 64:
        return "MEDIUM"
    if risk_score <= 84:
        return "HIGH"
    return "CRITICAL"


def get_recommended_action(status: str, risk_level: str) -> str:
    if status == "THREAT":
        if risk_level == "CRITICAL":
            return (
                "Do not click links or open attachments. Verify the sender through "
                "an independent trusted channel and report the message."
            )

        if risk_level == "HIGH":
            return (
                "Treat the message as suspicious. Do not provide credentials or "
                "financial information until the sender is independently verified."
            )

        return (
            "Treat the message cautiously and verify the sender before clicking "
            "links, opening attachments, or sharing sensitive information."
        )

    if risk_level in {"MEDIUM", "LOW"}:
        return (
            "The message was classified as legitimate, but some uncertainty remains. "
            "Verify unexpected requests before taking action."
        )

    return "The message was classified as legitimate. Continue normal security hygiene."


# ---------------------------------------------------------------------------
# Public inference function
# ---------------------------------------------------------------------------


def predict_message(
    message: str,
    subject: str | None = None,
) -> dict[str, Any]:
    """Analyze one message with the final calibrated detector."""
    combined_text = build_message(subject, message)
    model = _load_model()

    probability_matrix = model.predict_proba([combined_text])
    classes = list(model.classes_)

    if 1 not in classes:
        raise RuntimeError("Loaded phishing model does not contain THREAT class 1.")

    threat_index = classes.index(1)
    threat_probability = float(probability_matrix[0][threat_index])

    status = (
        "THREAT"
        if threat_probability >= DECISION_THRESHOLD
        else "LEGITIMATE"
    )

    threat_score = round(threat_probability * 100, 2)
    risk_score = round(threat_score)
    risk_level = get_risk_level(risk_score)

    signals = build_security_signals(combined_text, threat_probability)
    recommended_action = get_recommended_action(status, risk_level)

    return {
        "detector": "DeepShield Phishing Detector v2",
        "status": status,
        "threat_score": threat_score,
        "decision_threshold": DECISION_THRESHOLD * 100,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "security_signals": signals,
        "recommended_action": recommended_action,
        "models": {
            "vectorizer": "TF-IDF word n-grams (1,2)",
            "classifier": "Linear SVM",
            "calibration": "Sigmoid calibration",
        },
    }


# ---------------------------------------------------------------------------
# Local smoke test
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    examples = [
        {
            "name": "legitimate-style message",
            "subject": "Team meeting tomorrow",
            "message": "Hi team, the project meeting is scheduled for 10 AM tomorrow.",
        },
        {
            "name": "suspicious message",
            "subject": "Urgent account verification required",
            "message": (
                "Your account will be suspended immediately. Verify your password "
                "and login at https://example.com/verify"
            ),
        },
    ]

    for example in examples:
        print("-" * 80)
        print(example["name"])
        print(predict_message(example["message"], example["subject"]))
