from fastapi import APIRouter, Depends

from app.contracts.admin_contracts import HealthResponse
from app.core.config import Settings, get_settings
from app.core.firebase_client import get_firebase_status

router = APIRouter()


@router.get("/health", response_model=HealthResponse)
def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Return service readiness and Firebase initialization state."""
    fb_status = get_firebase_status()
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        environment=settings.app_env,
        firebase_configured=fb_status.configured,
        firebase_initialized=fb_status.initialized,
    )
