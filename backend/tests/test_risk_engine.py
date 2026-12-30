
import pytest

from app.services.risk_engine import (
    calculate_risk,
    normalize_finding,
)


def test_benign_url_with_high_score_does_not_inflate_risk():
    result = calculate_risk([
        {
            "source": "url",
            "status": "SAFE",
            "risk_score": 99,
        }
    ])

    assert result["threat_detected"] is False
    assert result["risk_score"] == 0
    assert result["severity"] == "SAFE"
    assert result["detectors_triggered"] == []


@pytest.mark.parametrize(
    "confidence",
    [1.5, float("nan"), float("inf"), float("-inf")],
)
def test_nids_rejects_invalid_confidence(confidence):
    finding = {
        "source": "nids",
        "is_attack": True,
        "confidence": confidence,
        "attack_type": "Suspicious traffic",
    }

    with pytest.raises(ValueError):
        normalize_finding(finding)


def test_valid_nids_confidence_produces_source_score():
    finding = {
        "source": "nids",
        "is_attack": True,
        "confidence": 0.95,
        "attack_type": "Suspicious traffic",
    }

    normalized = normalize_finding(finding)

    assert normalized["detected"] is True
    assert normalized["source_score"] == 95
    assert normalized["score_basis"] == "ml_confidence"


def test_unrelated_detector_findings_receive_no_corroboration_bonus():
    result = calculate_risk([
        {
            "source": "nids",
            "is_attack": True,
            "confidence": 0.60,
            "attack_type": "Suspicious network traffic",
            "src_ip": "192.168.1.10",
        },
        {
            "source": "phishing",
            "status": "THREAT",
            "risk_score": 40,
        },
    ])

    assert result["threat_detected"] is True
    assert result["risk_score"] == 60
    assert result["corroboration_bonus"] == 0
    assert result["detectors_triggered"] == ["nids", "phishing"]


def test_no_detected_findings_produce_safe_zero_score():
    result = calculate_risk([
        {
            "source": "url",
            "status": "SAFE",
            "risk_score": 0,
        },
        {
            "source": "phishing",
            "status": "SAFE",
            "risk_score": 0,
        },
    ])

    assert result["threat_detected"] is False
    assert result["risk_score"] == 0
    assert result["severity"] == "SAFE"
    assert result["corroboration_bonus"] == 0
    assert result["detectors_triggered"] == []
    assert result["reasons"] == [
        "No detector reported a confirmed threat."
    ]
