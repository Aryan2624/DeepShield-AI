
from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from app.services.risk_engine import calculate_risk

from app.database.alert_repository import (
    create_alert,
    list_alerts,
    get_alert,
    update_alert_status,
    get_alert_analytics,
)


router = APIRouter(
    prefix="/api/risk",
    tags=["Unified Risk Engine"],
)


# Request Schemas

class RiskAggregationRequest(BaseModel):
    findings: list[dict]


class AlertStatusUpdate(BaseModel):
    status: Literal["OPEN", "ACKNOWLEDGED", "RESOLVED"]


# Unified Risk Aggregation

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


# Retrieve and Filter Alerts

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
        severity=severity,
        status=status,
    )

    return {
        "success": True,
        "data": result,
    }


# Retrieve Individual Alert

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


# Update Alert Status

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


# SOC Analytics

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
