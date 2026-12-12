from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.router import api_router
from app.core.api_keys import get_api_key_store
from app.core.config import get_settings
from app.core.database import get_db
from app.core.errors import register_exception_handlers
from app.core.firebase_client import init_firebase, sync_bootstrap_admin_claims
from app.core.logging_config import configure_logging
from app.core.security_status import validate_production_security
from app.core.session_auth import get_auth_store
from app.modules.ai_leak.fingerprint import get_fingerprint_registry
from app.modules.offline.bundle_builder import get_offline_bundle_store
from app.modules.offline.exam_lifecycle import get_exam_lifecycle_store
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.paper_engine.watermarker import get_watermark_store
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.dual_boss_firewall import get_dual_boss_firewall
from app.modules.security.key_vault import get_key_vault
from app.modules.security.split_storage import get_split_storage_engine
from app.modules.security.trustee_quorum import get_trustee_quorum_manager


def reload_all_persistent_stores(settings=None) -> None:
    cfg = settings or get_settings()
    get_db().configure(cfg)
    get_auth_store().reload_from_db()
    get_api_key_store().reload_from_db()
    get_paper_repository().reload_from_db()
    get_watermark_store().reload_from_db()
    get_key_vault().configure_and_reload(cfg)
    get_security_audit_logger().reload_from_db()
    get_trustee_quorum_manager().reload_from_db()
    get_dual_boss_firewall().reload_from_db()
    get_split_storage_engine().reload_from_db()
    get_offline_bundle_store().reload_from_db()
    get_exam_lifecycle_store().reload_from_db()
    get_fingerprint_registry().reload_from_db()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    logger = configure_logging(settings.log_level)
    if settings.is_production:
        failures = validate_production_security(settings)
        if failures:
            raise RuntimeError(
                "Production startup blocked due to missing or invalid security configuration: "
                + ", ".join(failures)
            )
    reload_all_persistent_stores(settings)
    fb_status = init_firebase(settings)
    if fb_status.initialized:
        sync_bootstrap_admin_claims(settings.bootstrap_admin_email)
    get_auth_store().bootstrap_from_settings(settings)
    get_api_key_store().bootstrap_from_settings(settings)
    logger.info(
        "Application startup complete (env=%s, db_schema=v%s, firebase_configured=%s, firebase_initialized=%s)",
        settings.app_env,
        get_db().get_schema_version(),
        fb_status.configured,
        fb_status.initialized,
    )
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    docs_url = "/docs" if settings.enable_api_docs else None
    redoc_url = "/redoc" if settings.enable_api_docs else None
    openapi_url = "/openapi.json" if settings.enable_api_docs else None

    application = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        lifespan=lifespan,
        docs_url=docs_url,
        redoc_url=redoc_url,
        openapi_url=openapi_url,
    )

    register_exception_handlers(application)

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-API-Key",
            "X-Split-Key",
            "X-Combine-Key",
            "X-Verify-Key",
        ],
    )

    application.include_router(api_router, prefix=settings.api_v1_prefix)
    return application


app = create_app()
