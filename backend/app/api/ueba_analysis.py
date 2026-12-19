
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from app.services.ueba_service import (
    train_ueba_detector,
    analyze_ueba_events,
    get_ueba_status,
)


router = APIRouter(
    prefix="/api/ueba",
    tags=["User and Entity Behavior Analytics"],
)


# =====================================================
# REQUEST SCHEMAS
# =====================================================

class UEBAAnalysisRequest(BaseModel):
    events: list[dict] = Field(
        ...,
        min_length=1,
        max_length=10000,
    )


class UEBATrainingRequest(BaseModel):
    force: bool = False


# =====================================================
# DETECTOR STATUS
# =====================================================

@router.get("/status")
def ueba_status():
    return {
        "success": True,
        "data": get_ueba_status(),
    }


# =====================================================
# TRAIN DETECTOR
# =====================================================

@router.post("/train")
def train_detector(request: UEBATrainingRequest):
    try:
        result = train_ueba_detector(
            force=request.force,
        )

        return result

    except (ValueError, FileNotFoundError) as exc:
        raise HTTPException(
            status_code=500,
            detail=str(exc),
        )


# =====================================================
# ANALYZE AUTHENTICATION EVENTS
# =====================================================

@router.post("/analyze")
def analyze_events(request: UEBAAnalysisRequest):
    try:
        return analyze_ueba_events(request.events)

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        )

    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=500,
            detail=str(exc),
        )

    except RuntimeError as exc:
        raise HTTPException(
            status_code=503,
            detail=str(exc),
        )
