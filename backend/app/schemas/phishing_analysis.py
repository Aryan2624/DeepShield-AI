from typing import Literal

from pydantic import BaseModel, Field


class PhishingAnalysisRequest(BaseModel):
    subject: str | None = Field(
        default=None,
        max_length=500,
        description="Optional email or message subject.",
    )

    message: str = Field(
        min_length=1,
        max_length=100000,
        description="Email or message content to analyze.",
    )


class PhishingModelPipeline(BaseModel):
    vectorizer: str
    classifier: str
    calibration: str


class PhishingAnalysisResponse(BaseModel):
    detector: str

    status: Literal[
        "LEGITIMATE",
        "THREAT",
    ]

    threat_score: float = Field(
        ge=0,
        le=100,
    )

    decision_threshold: float = Field(
        ge=0,
        le=100,
    )

    risk_score: int = Field(
        ge=0,
        le=100,
    )

    risk_level: Literal[
        "SAFE",
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    ]

    security_signals: list[str]

    recommended_action: str

    models: PhishingModelPipeline