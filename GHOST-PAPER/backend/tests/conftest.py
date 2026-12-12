from __future__ import annotations

import os
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.firebase_client import reset_firebase_for_tests
from app.core.rate_limit import get_auth_rate_limiter
from app.core.session_auth import get_auth_store
from app.main import app


@pytest.fixture(autouse=True)
def _isolate_test_database(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    tmp_dir = tmp_path_factory.mktemp("gp_db")
    db_file = tmp_dir / "test_ghost_paper.db"
    # Prevent developer backend/.env secrets/Firebase settings from leaking into deterministic tests
    monkeypatch.setitem(Settings.model_config, "env_file", str(tmp_dir / ".env.test_isolated"))
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    monkeypatch.setenv("MASTER_KEK_SECRET", "test-kek-for-unit-suite")
    reset_firebase_for_tests()
    get_settings.cache_clear()
    get_db().configure(get_settings())
    get_auth_store().reset_for_tests()
    get_auth_rate_limiter().reset_for_tests()
    yield
    get_auth_rate_limiter().reset_for_tests()
    get_db().close()
    reset_firebase_for_tests()
    monkeypatch.undo()
    get_settings.cache_clear()


@pytest.fixture
def client() -> TestClient:
    with TestClient(app) as test_client:
        yield test_client
