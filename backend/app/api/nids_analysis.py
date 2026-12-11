from fastapi import APIRouter, HTTPException, status

from app.services.nids_service import NIDSService


router = APIRouter(
    prefix="/api/nids",
    tags=["Network Intrusion Detection"],
)

# One shared NIDS instance for the application.
nids_service = NIDSService(enable_ml_detection=True)


@router.get("/status")
def get_nids_status():
    return {
        "success": True,
        "data": {
            "running": nids_service.is_running,
            "active_flows": nids_service.flow_aggregator.flow_count,
            "total_alerts": len(nids_service.get_alerts()),
        },
    }


@router.post("/start")
def start_nids():
    if nids_service.is_running:
        return {
            "success": True,
            "message": "NIDS is already running",
        }

    try:
        nids_service.start()

        return {
            "success": True,
            "message": "NIDS monitoring started",
        }

    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"Could not start NIDS: {type(exc).__name__}",
        ) from exc


@router.post("/stop")
def stop_nids():
    try:
        nids_service.stop()

        return {
            "success": True,
            "message": "NIDS monitoring stopped",
        }

    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Could not stop NIDS: {type(exc).__name__}",
        ) from exc


@router.get("/flows")
def get_active_flows():
    return {
        "success": True,
        "data": nids_service.get_active_flows(),
        "count": nids_service.flow_aggregator.flow_count,
    }


@router.get("/alerts")
def get_nids_alerts():
    alerts = nids_service.get_alerts()

    return {
        "success": True,
        "data": alerts,
        "count": len(alerts),
    }


@router.delete("/alerts")
def clear_nids_alerts():
    nids_service.clear_alerts()

    return {
        "success": True,
        "message": "NIDS alerts cleared",
    }
