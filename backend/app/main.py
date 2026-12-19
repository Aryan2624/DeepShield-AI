
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.url_analysis import router as url_analysis_router
from app.api.phishing_analysis import router as phishing_analysis_router
from app.api.nids_analysis import router as nids_analysis_router
from app.api.risk_analysis import router as risk_analysis_router
from app.api.ueba_analysis import router as ueba_analysis_router

from app.core.config import get_settings
from app.services.ueba_service import train_ueba_detector


settings = get_settings()


# =====================================================
# APPLICATION LIFECYCLE
# =====================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Initialize UEBA when the application starts.
    """

    print("\nInitializing DeepShield AI...")

    print("Training UEBA detector using baseline data...")

    result = train_ueba_detector()

    print("UEBA initialization completed.")
    print(result)

    yield

    print("\nDeepShield AI shutting down...")


# =====================================================
# FASTAPI APPLICATION
# =====================================================

app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    description=(
        "AI-powered cybersecurity threat "
        "detection and monitoring platform."
    ),
    lifespan=lifespan,
)


# =====================================================
# CORS CONFIGURATION
# =====================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        settings.frontend_url,
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =====================================================
# API ROUTERS
# =====================================================

app.include_router(url_analysis_router)
app.include_router(phishing_analysis_router)
app.include_router(nids_analysis_router)
app.include_router(risk_analysis_router)
app.include_router(ueba_analysis_router)


# =====================================================
# ROOT ENDPOINT
# =====================================================

@app.get("/")
def root():
    return {
        "success": True,
        "message": "DeepShield AI API is running",
        "version": settings.app_version,
    }


# =====================================================
# HEALTH CHECK
# =====================================================

@app.get("/api/health")
def health_check():
    return {
        "success": True,
        "data": {
            "service": settings.app_name,
            "status": "healthy",
            "version": settings.app_version,
            "environment": settings.environment,
        },
    }
