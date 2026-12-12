from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_ROOT_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Environment-driven application configuration."""

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_ROOT_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "CIPHERVAULT API"
    app_env: Literal["development", "staging", "production"] = "development"
    api_v1_prefix: str = "/api/v1"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    allowed_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    enable_docs_in_production: bool = False

    firebase_project_id: str | None = Field(default=None)
    firebase_credentials_path: str | None = Field(default=None)

    session_secret: str | None = Field(default=None)
    session_ttl_minutes: int = Field(default=10, ge=1, le=10)
    database_path: str = Field(default="./data/ghost_paper.db")
    persistence_backend: Literal["sqlite", "hybrid", "firestore"] = "sqlite"
    auth_rate_limit_window_seconds: int = Field(default=60, ge=1, le=3600)
    auth_rate_limit_max_attempts: int = Field(default=20, ge=2, le=1000)
    bootstrap_admin_email: str | None = Field(default=None)
    bootstrap_admin_password: str | None = Field(default=None)
    super_admin_1_email: str | None = Field(default=None)
    super_admin_1_password: str | None = Field(default=None)
    super_admin_1_code: str | None = Field(default=None)
    super_admin_1_code_hash: str | None = Field(default=None)
    super_admin_2_email: str | None = Field(default=None)
    super_admin_2_password: str | None = Field(default=None)
    super_admin_2_code: str | None = Field(default=None)
    super_admin_2_code_hash: str | None = Field(default=None)

    trustee_quorum_threshold: int = Field(default=3, ge=3, le=5)
    trustee_total_count: int = Field(default=5, ge=3, le=10)
    offline_payload_max_bytes: int = Field(default=200, ge=1, le=200)

    # Member 3 stage API keys (optional; loaded from env, stored hashed in memory)
    dual_boss_api_key: str | None = Field(default=None)
    split_store_api_key: str | None = Field(default=None)
    combine_api_key: str | None = Field(default=None)
    verify_api_key: str | None = Field(default=None)
    master_kek_secret: str | None = Field(default=None)
    boss_1_code: str | None = Field(default=None)
    boss_2_code: str | None = Field(default=None)
    dual_boss_sync_window_seconds: int = Field(default=30, ge=5, le=300)
    dual_boss_ttl_seconds: int = Field(default=300, ge=30, le=3600)

    hf_model_name: str = "Avinash250325/T5BaseQuestionGeneration"
    hf_token: str | None = Field(default=None)
    enable_ml_model_download: bool = False
    paper_archive_path: str | None = Field(default=None)

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @property
    def enable_api_docs(self) -> bool:
        return not self.is_production or self.enable_docs_in_production

    @property
    def cors_origins(self) -> list[str]:
        origins = [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]
        if self.is_production:
            return [origin for origin in origins if origin != "*"]
        return origins

    @property
    def is_firebase_configured(self) -> bool:
        def _is_real(val: str | None) -> bool:
            if not val or not val.strip():
                return False
            lowered = val.strip().lower()
            return "your-project-id" not in lowered and "placeholder" not in lowered

        return _is_real(self.firebase_credentials_path) or _is_real(self.firebase_project_id)


@lru_cache
def get_settings() -> Settings:
    return Settings()
