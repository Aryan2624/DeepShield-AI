
from fastapi import APIRouter, HTTPException

from app.schemas.phishing_analysis import (
    PhishingAnalysisRequest,
    PhishingAnalysisResponse,
)
from app.services.phishing_detection_service import (
    analyze_phishing_message,
)
from app.services.risk_integration import record_detection


router = APIRouter(
    prefix="/api/phishing",
    tags=["Phishing Detection"],
)


@router.post(
    "/analyze",
    response_model=PhishingAnalysisResponse,
)
def analyze_phishing(
    request: PhishingAnalysisRequest,
):
    """Analyze an email or message for phishing-related threats."""

    try:
        result = analyze_phishing_message(
            message=request.message,
            subject=request.subject,
        )

        record_detection(
            source="phishing",
            result=result,
        )

        return result

    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    except FileNotFoundError as exc:
        raise HTTPException(
            status_code=503,
            detail=(
                "Phishing detection model is unavailable. "
                "Please verify that the trained model exists."
            ),
        ) from exc

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Phishing analysis failed: {exc}",
        ) from exc
