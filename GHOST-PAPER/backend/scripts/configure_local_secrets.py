"""Interactive local secret configurator using masked getpass prompts (never echoes secrets)."""

from __future__ import annotations

import getpass
import secrets
import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.session_auth import hash_password  # noqa: E402


def main() -> None:
    env_path = BACKEND_ROOT / ".env"
    print("CIPHERVAULT — Local Secure Configuration (masked input; zero secrets echoed)")

    sa1_email = input("Super Admin 1 email [admin1@institution.edu]: ").strip() or "admin1@institution.edu"
    sa1_pass = getpass.getpass("Super Admin 1 password (hidden): ").strip()
    sa1_code = getpass.getpass("Super Admin 1 auth code (hidden, separate from Dual-Boss): ").strip()

    sa2_email = input("Super Admin 2 email [admin2@institution.edu]: ").strip() or "admin2@institution.edu"
    sa2_pass = getpass.getpass("Super Admin 2 password (hidden): ").strip()
    sa2_code = getpass.getpass("Super Admin 2 auth code (hidden, separate from Dual-Boss): ").strip()

    if sa1_code == sa2_code and sa1_code:
        raise SystemExit("ERROR: Super Admin 1 and Super Admin 2 codes must be distinct.")

    fb_project = input("Firebase Project ID [ghost-paper-52668]: ").strip() or "ghost-paper-52668"
    fb_cred_path = input("Absolute path to Firebase Admin service-account JSON (optional): ").strip()
    persistence = input("Persistence backend (sqlite/hybrid/firestore) [hybrid]: ").strip() or "hybrid"

    lines = [
        "APP_ENV=development",
        "APP_NAME=CIPHERVAULT API",
        "LOG_LEVEL=INFO",
        "ALLOWED_ORIGINS=http://localhost:5173,http://127.0.0.1:5173",
        "ENABLE_DOCS_IN_PRODUCTION=false",
        f"SESSION_SECRET={secrets.token_hex(32)}",
        "SESSION_TTL_MINUTES=10",
        "DATABASE_PATH=./data/ghost_paper.db",
        f"PERSISTENCE_BACKEND={persistence}",
        "AUTH_RATE_LIMIT_WINDOW_SECONDS=60",
        "AUTH_RATE_LIMIT_MAX_ATTEMPTS=20",
        f"SUPER_ADMIN_1_EMAIL={sa1_email}",
        f"SUPER_ADMIN_1_PASSWORD={sa1_pass}",
        f"SUPER_ADMIN_1_CODE_HASH={hash_password(sa1_code) if sa1_code else ''}",
        f"SUPER_ADMIN_2_EMAIL={sa2_email}",
        f"SUPER_ADMIN_2_PASSWORD={sa2_pass}",
        f"SUPER_ADMIN_2_CODE_HASH={hash_password(sa2_code) if sa2_code else ''}",
        f"FIREBASE_PROJECT_ID={fb_project}",
        f"FIREBASE_CREDENTIALS_PATH={fb_cred_path}",
        "TRUSTEE_QUORUM_THRESHOLD=3",
        "TRUSTEE_TOTAL_COUNT=5",
        "OFFLINE_PAYLOAD_MAX_BYTES=200",
        f"MASTER_KEK_SECRET={secrets.token_hex(32)}",
        f"DUAL_BOSS_API_KEY=ak_dualboss_{secrets.token_hex(16)}",
        f"SPLIT_STORE_API_KEY=ak_splitstore_{secrets.token_hex(16)}",
        f"COMBINE_API_KEY=ak_combine_{secrets.token_hex(16)}",
        f"VERIFY_API_KEY=ak_verify_{secrets.token_hex(16)}",
        f"BOSS_1_CODE=ENC_B1_{secrets.token_hex(32)}",
        f"BOSS_2_CODE=ENC_B2_{secrets.token_hex(32)}",
        "DUAL_BOSS_SYNC_WINDOW_SECONDS=30",
        "DUAL_BOSS_TTL_SECONDS=300",
        "HF_MODEL_NAME=Avinash250325/T5BaseQuestionGeneration",
        "HF_TOKEN=",
        "ENABLE_ML_MODEL_DOWNLOAD=false",
    ]
    env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("Wrote GHOST-PAPER/backend/.env locally (gitignored). Verify via GET /api/v1/admin/security-status.")


if __name__ == "__main__":
    main()
