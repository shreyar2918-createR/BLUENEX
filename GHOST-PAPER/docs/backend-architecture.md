# CIPHERVAULT — Backend Architecture

## 1. Overview
All backend services live inside a **single FastAPI application** under `GHOST-PAPER/backend/`. Team members must integrate their domain logic into `backend/app/modules/` and wire them to the shared routes in `backend/app/api/routes/` without creating separate web servers or separate FastAPI instances.

## 2. Backend Directory Structure
```text
backend/
├── .env.example
├── pyproject.toml
├── requirements.txt
├── app/
│   ├── main.py                      # Single FastAPI entrypoint, CORS, lifespan, error handlers
│   ├── core/
│   │   ├── config.py                # Environment-driven Settings (dev/staging/production)
│   │   ├── roles.py                 # Canonical 5-role UserRole enum
│   │   ├── firebase_client.py       # Firebase Admin initialization & ID token verification
│   │   ├── dependencies.py          # get_current_user, require_roles, enforce_centre_scope
│   │   ├── logging_config.py        # Redacted structured logging (SensitiveDataFilter)
│   │   └── errors.py                # Consistent ErrorResponse handlers (HTTP/422/500)
│   ├── contracts/                   # Shared Pydantic v2 request/response DTOs
│   │   ├── admin_contracts.py
│   │   ├── paper_engine_contracts.py
│   │   ├── security_contracts.py
│   │   ├── ai_leak_contracts.py
│   │   └── offline_contracts.py
│   ├── api/
│   │   ├── router.py                # Mounts all route groups under /api/v1
│   │   └── routes/                  # Thin HTTP handlers enforcing RBAC & contracts
│   │       ├── health.py
│   │       ├── admin.py
│   │       ├── paper_engine.py
│   │       ├── security.py
│   │       ├── ai_leak.py
│   │       └── offline.py
│   └── modules/                     # Team-owned domain implementations
│       ├── paper_engine/            # Member 2
│       ├── security/                # Member 3
│       ├── ai_leak/                 # Member 4
│       └── offline/                 # Member 4
└── tests/
```

## 3. FastAPI Entry Point (`app/main.py`)
- `create_app()` loads `Settings` from `.env`, configures CORS from `ALLOWED_ORIGINS` (stripping `*` in production), disables `/docs`, `/redoc`, and `/openapi.json` in `production` unless `ENABLE_DOCS_IN_PRODUCTION=true`, registers global exception handlers (`register_exception_handlers`), and mounts `api_router` at `/api/v1`.
- During `lifespan`, `configure_logging()` sets up `SensitiveDataFilter` and `init_firebase(settings)` initializes Firebase Admin **only** when real non-placeholder credentials/project config are supplied.

## 4. Route Organization (`/api/v1`)
| Prefix | Router File | Allowed Roles | Owner |
| :--- | :--- | :--- | :--- |
| `/health` | `routes/health.py` | Public (no auth required) | Member 1 (Core) |
| `/admin/*` | `routes/admin.py` | `super_admin` (`investigation_team` on audit logs) | Member 1 (Core) |
| `/papers/*` | `routes/paper_engine.py` | `question_setter`, `super_admin` | Member 2 |
| `/security/*` | `routes/security.py` | `trustee`, `question_setter` (seal), `super_admin` | Member 3 |
| `/ai-leak/*` | `routes/ai_leak.py` | `investigation_team`, `question_setter` (fingerprints), `super_admin` | Member 4 |
| `/offline/*` | `routes/offline.py` | `examination_centre` (centre-scoped), `super_admin` | Member 4 |

## 5. Authentication & Authorization Flow
1. Client authenticates with Firebase Authentication and sends `Authorization: Bearer <Firebase ID Token>`.
2. `get_current_user` calls `verify_firebase_token()` (`firebase_admin.auth.verify_id_token(..., check_revoked=True)`).
3. Fails closed:
   - Missing/malformed/invalid/expired token -> `401 Unauthorized`
   - Firebase Admin not initialized -> `503 Service Unavailable`
   - Missing or unrecognized `role` custom claim -> `403 Forbidden`
4. `require_roles(*allowed_roles)` checks the verified token's `role` claim server-side—client-supplied roles in headers or JSON bodies are never trusted.
5. `enforce_centre_scope()` restricts `examination_centre` tokens to their own `centre_id` claim.
