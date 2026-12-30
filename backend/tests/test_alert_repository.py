
from datetime import datetime, timezone

import pytest

from app.database import alert_repository as repository


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    data_dir = tmp_path / "data"
    database_path = data_dir / "test_deepshield.db"

    monkeypatch.setattr(repository, "DATA_DIR", data_dir)
    monkeypatch.setattr(repository, "DB_PATH", database_path)

    repository.init_db()

    return database_path


def sample_event(risk_score=75):
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "risk_score": risk_score,
        "severity": "HIGH" if risk_score >= 65 else "MEDIUM",
        "threat_detected": True,
        "detectors_triggered": ["nids"],
        "corroboration_bonus": 0,
        "reasons": ["Test security finding"],
        "findings": [
            {
                "source": "nids",
                "attack_type": "TEST_ATTACK",
            }
        ],
    }


def test_create_and_retrieve_alert(isolated_database):
    created = repository.create_alert(sample_event())

    assert created["id"] is not None
    assert created["event_id"]
    assert created["risk_score"] == 75
    assert created["severity"] == "HIGH"
    assert created["threat_detected"] is True
    assert created["status"] == "OPEN"

    retrieved = repository.get_alert(created["id"])

    assert retrieved is not None
    assert retrieved["event_id"] == created["event_id"]
    assert retrieved["findings"][0]["source"] == "nids"


def test_list_alerts_with_filters(isolated_database):
    repository.create_alert(sample_event(75))
    repository.create_alert(sample_event(55))

    result = repository.list_alerts(
        severity="HIGH",
        status="OPEN",
    )

    assert result["total"] == 1
    assert len(result["items"]) == 1
    assert result["items"][0]["severity"] == "HIGH"


def test_update_alert_status(isolated_database):
    created = repository.create_alert(sample_event())

    updated = repository.update_alert_status(
        created["id"],
        "ACKNOWLEDGED",
    )

    assert updated is not None
    assert updated["status"] == "ACKNOWLEDGED"
    assert updated["updated_at"] >= created["updated_at"]


def test_incident_action_lifecycle(isolated_database):
    created = repository.create_alert(sample_event())

    action = repository.add_incident_action(
        alert_id=created["id"],
        action_type="INVESTIGATION",
        notes="Investigating the detected network activity.",
        actor="SOC Analyst",
    )

    assert action is not None
    assert action["alert_id"] == created["id"]
    assert action["action_type"] == "INVESTIGATION"

    history = repository.get_incident_actions(created["id"])

    assert len(history) == 1
    assert history[0]["notes"] == (
        "Investigating the detected network activity."
    )


def test_incident_action_rejects_missing_alert(isolated_database):
    action = repository.add_incident_action(
        alert_id=999999,
        action_type="INVESTIGATION",
        notes="This alert does not exist.",
    )

    assert action is None


def test_duplicate_fingerprint_does_not_create_second_alert(
    isolated_database,
):
    first = repository.create_alert(
        sample_event(75),
        source_fingerprint="test-fingerprint-001",
    )

    second = repository.create_alert(
        sample_event(85),
        source_fingerprint="test-fingerprint-001",
    )

    assert first["id"] == second["id"]

    result = repository.list_alerts()

    assert result["total"] == 1


def test_duplicate_alert_merges_detector_names_reasons_and_findings(
    isolated_database,
):
    first_event = sample_event(55)

    second_event = sample_event(75)
    second_event["detectors_triggered"] = ["phishing", "nids"]
    second_event["reasons"] = [
        "Test security finding",
        "Suspicious phishing activity",
    ]
    second_event["findings"] = [
        {
            "source": "phishing",
            "attack_type": "PHISHING_MESSAGE",
        },
        {
            "source": "nids",
            "attack_type": "TEST_ATTACK",
        },
    ]

    first = repository.create_alert(
        first_event,
        source_fingerprint="merge-test-001",
    )

    merged = repository.create_alert(
        second_event,
        source_fingerprint="merge-test-001",
    )

    assert merged["id"] == first["id"]

    assert set(merged["detectors_triggered"]) == {
        "nids",
        "phishing",
    }

    assert "Test security finding" in merged["reasons"]
    assert "Suspicious phishing activity" in merged["reasons"]

    assert {
        "source": "nids",
        "attack_type": "TEST_ATTACK",
    } in merged["findings"]

    assert {
        "source": "phishing",
        "attack_type": "PHISHING_MESSAGE",
    } in merged["findings"]

    assert len(merged["findings"]) == 2


def test_duplicate_alert_keeps_highest_risk_score_and_severity(
    isolated_database,
):
    first = repository.create_alert(
        sample_event(55),
        source_fingerprint="risk-merge-001",
    )

    second = repository.create_alert(
        sample_event(75),
        source_fingerprint="risk-merge-001",
    )

    assert first["id"] == second["id"]
    assert second["risk_score"] == 75
    assert second["severity"] == "HIGH"


def test_duplicate_alert_preserves_existing_incident_status(
    isolated_database,
):
    first = repository.create_alert(
        sample_event(75),
        source_fingerprint="status-merge-001",
    )

    updated = repository.update_alert_status(
        first["id"],
        "ACKNOWLEDGED",
    )

    assert updated is not None
    assert updated["status"] == "ACKNOWLEDGED"

    merged = repository.create_alert(
        sample_event(85),
        source_fingerprint="status-merge-001",
    )

    assert merged["id"] == first["id"]
    assert merged["status"] == "ACKNOWLEDGED"


def test_duplicate_alert_does_not_duplicate_existing_evidence(
    isolated_database,
):
    event = sample_event(75)

    first = repository.create_alert(
        event,
        source_fingerprint="evidence-merge-001",
    )

    second = repository.create_alert(
        sample_event(75),
        source_fingerprint="evidence-merge-001",
    )

    assert first["id"] == second["id"]
    assert second["detectors_triggered"] == ["nids"]
    assert second["reasons"] == ["Test security finding"]
    assert len(second["findings"]) == 1
