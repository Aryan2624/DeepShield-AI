
from fastapi.testclient import TestClient

from app.main import app
from app.api import risk_analysis


client = TestClient(app)


def test_aggregate_risk_saves_detected_threat(monkeypatch):
    risk_result = {
        "threat_detected": True,
        "risk_score": 75,
        "severity": "HIGH",
        "detectors_triggered": ["nids"],
    }

    saved_alert = {
        "event_id": "test-event-001",
        "id": 101,
    }

    monkeypatch.setattr(
        risk_analysis,
        "calculate_risk",
        lambda findings: risk_result.copy(),
    )

    monkeypatch.setattr(
        risk_analysis,
        "create_alert",
        lambda result: saved_alert,
    )

    response = client.post(
        "/api/risk/aggregate",
        json={"findings": [{"source": "nids"}]},
    )

    assert response.status_code == 200

    data = response.json()["data"]

    assert data["threat_detected"] is True
    assert data["alert_id"] == 101
    assert data["event_id"] == "test-event-001"


def test_aggregate_risk_does_not_save_safe_result(monkeypatch):
    risk_result = {
        "threat_detected": False,
        "risk_score": 10,
        "severity": "SAFE",
        "detectors_triggered": [],
    }

    def unexpected_save(result):
        raise AssertionError("Safe result should not be saved as an alert.")

    monkeypatch.setattr(
        risk_analysis,
        "calculate_risk",
        lambda findings: risk_result.copy(),
    )

    monkeypatch.setattr(
        risk_analysis,
        "create_alert",
        unexpected_save,
    )

    response = client.post(
        "/api/risk/aggregate",
        json={"findings": []},
    )

    assert response.status_code == 200
    assert response.json()["data"]["threat_detected"] is False


def test_aggregate_risk_rejects_invalid_findings(monkeypatch):
    def raise_value_error(findings):
        raise ValueError("Invalid finding.")

    monkeypatch.setattr(
        risk_analysis,
        "calculate_risk",
        raise_value_error,
    )

    response = client.post(
        "/api/risk/aggregate",
        json={"findings": [{"source": "invalid"}]},
    )

    assert response.status_code == 400


def test_alert_list_endpoint(monkeypatch):
    monkeypatch.setattr(
        risk_analysis,
        "list_alerts",
        lambda **kwargs: {
            "total": 1,
            "items": [{"id": 1, "severity": "HIGH"}],
        },
    )

    response = client.get("/api/risk/alerts")

    assert response.status_code == 200
    assert response.json()["data"]["total"] == 1


def test_alert_filter_rejects_invalid_severity():
    response = client.get(
        "/api/risk/alerts?severity=INVALID"
    )

    assert response.status_code == 400


def test_alert_filter_rejects_invalid_status():
    response = client.get(
        "/api/risk/alerts?status=INVALID"
    )

    assert response.status_code == 400


def test_get_missing_alert(monkeypatch):
    monkeypatch.setattr(
        risk_analysis,
        "get_alert",
        lambda alert_id: None,
    )

    response = client.get("/api/risk/alerts/999999")

    assert response.status_code == 404


def test_update_missing_alert(monkeypatch):
    monkeypatch.setattr(
        risk_analysis,
        "update_alert_status",
        lambda alert_id, status: None,
    )

    response = client.patch(
        "/api/risk/alerts/999999/status",
        json={"status": "ACKNOWLEDGED"},
    )

    assert response.status_code == 404


def test_create_incident_action_validation():
    response = client.post(
        "/api/risk/alerts/1/actions",
        json={
            "action_type": "INVALID",
            "notes": "Test action",
        },
    )

    assert response.status_code == 422


def test_analytics_endpoint(monkeypatch):
    monkeypatch.setattr(
        risk_analysis,
        "get_alert_analytics",
        lambda days: {
            "total_alerts": 5,
            "days": days,
        },
    )

    response = client.get("/api/risk/analytics?days=7")

    assert response.status_code == 200
    assert response.json()["data"]["total_alerts"] == 5
def test_alert_filters_are_normalized(monkeypatch):
    captured = {}

    def mock_list_alerts(**kwargs):
        captured.update(kwargs)
        return {"total": 0, "items": []}

    monkeypatch.setattr(
        risk_analysis,
        "list_alerts",
        mock_list_alerts,
    )

    response = client.get(
        "/api/risk/alerts?severity=high&status=open"
    )

    assert response.status_code == 200
    assert captured["severity"] == "HIGH"
    assert captured["status"] == "OPEN"