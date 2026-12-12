from fastapi import APIRouter

from app.api.routes import admin, ai_leak, auth, health, offline, paper_engine, security

api_router = APIRouter()
api_router.include_router(health.router, tags=["health"])
api_router.include_router(auth.router, prefix="/auth", tags=["auth"])
api_router.include_router(admin.router, prefix="/admin", tags=["admin"])
api_router.include_router(paper_engine.router, prefix="/papers", tags=["paper_engine"])
api_router.include_router(security.router, prefix="/security", tags=["security"])
api_router.include_router(ai_leak.router, prefix="/ai-leak", tags=["ai_leak"])
api_router.include_router(offline.router, prefix="/offline", tags=["offline"])
