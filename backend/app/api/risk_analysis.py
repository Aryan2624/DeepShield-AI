
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from app.services.risk_engine import calculate_risk

from app.database.alert_repository import (
    create_alert,
    list_alerts,
    get_alert,
    update_alert_status,
    get_alert_analytics,
    add_incident_action,
    get_incident_actions,
)


router = APIRouter(
    prefix="/api/risk",
    tags=["Unified Risk Engine"],
)


# =====================================================
# REQUEST SCHEMAS
# =====================================================

class RiskAggregationRequest(BaseModel):
    findings: list[dict]


class AlertStatusUpdate(BaseModel):
    status: Literal["OPEN", "ACKNOWLEDGED", "RESOLVED"]


class IncidentActionCreate(BaseModel):
    action_type: Literal[
        "INVESTIGATION",
        "CONTAINMENT",
        "ERADICATION",
        "RECOVERY",
        "NOTE",
    ]
    notes: str = Field(min_length=1, max_length=5000)
    actor: str | None = Field(default=None, max_length=120)


# =====================================================
# UNIFIED RISK AGGREGATION
# =====================================================

@router.post("/aggregate")
def aggregate_risk(request: RiskAggregationRequest):
    try:
        result = calculate_risk(request.findings)

        if result["threat_detected"]:
            saved_alert = create_alert(result)

            result["event_id"] = saved_alert["event_id"]
            result["alert_id"] = saved_alert["id"]

        return {
            "success": True,
            "data": result,
        }

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )


# =====================================================
# RETRIEVE AND FILTER ALERTS
# =====================================================

@router.get("/alerts")
def get_alerts(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
):
    allowed_severities = {
        "SAFE",
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    }

    allowed_statuses = {
        "OPEN",
        "ACKNOWLEDGED",
        "RESOLVED",
    }

    if severity and severity.upper() not in allowed_severities:
        raise HTTPException(
            status_code=400,
            detail="Invalid severity filter.",
        )

    if status and status.upper() not in allowed_statuses:
        raise HTTPException(
            status_code=400,
            detail="Invalid status filter.",
        )

    result = list_alerts(
        limit=limit,
        offset=offset,
        severity=severity.upper() if severity else None,
        status=status.upper() if status else None,
    )

    return {
        "success": True,
        "data": result,
    }


# =====================================================
# RETRIEVE INDIVIDUAL ALERT
# =====================================================

@router.get("/alerts/{alert_id}")
def get_alert_by_id(alert_id: int):
    alert = get_alert(alert_id)

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found.",
        )

    return {
        "success": True,
        "data": alert,
    }


# =====================================================
# UPDATE ALERT STATUS
# =====================================================

@router.patch("/alerts/{alert_id}/status")
def change_alert_status(
    alert_id: int,
    request: AlertStatusUpdate,
):
    alert = update_alert_status(
        alert_id,
        request.status,
    )

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found.",
        )

    return {
        "success": True,
        "message": "Alert status updated.",
        "data": alert,
    }


# =====================================================
# CREATE INCIDENT ACTION
# =====================================================

@router.post("/alerts/{alert_id}/actions")
def create_incident_action(
    alert_id: int,
    request: IncidentActionCreate,
):
    action = add_incident_action(
        alert_id=alert_id,
        action_type=request.action_type,
        notes=request.notes.strip(),
        actor=request.actor.strip() if request.actor else None,
    )

    if action is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found.",
        )

    return {
        "success": True,
        "message": "Incident action recorded.",
        "data": action,
    }


# =====================================================
# RETRIEVE INCIDENT ACTION HISTORY
# =====================================================

@router.get("/alerts/{alert_id}/actions")
def get_incident_action_history(alert_id: int):
    alert = get_alert(alert_id)

    if alert is None:
        raise HTTPException(
            status_code=404,
            detail="Alert not found.",
        )

    actions = get_incident_actions(alert_id)

    return {
        "success": True,
        "data": actions,
    }


# =====================================================
# SOC ANALYTICS
# =====================================================

@router.get("/analytics")
def risk_analytics(
    days: int = Query(
        default=7,
        ge=1,
        le=90,
    ),
):
    result = get_alert_analytics(days=days)

    return {
        "success": True,
        "data": result,
    }
