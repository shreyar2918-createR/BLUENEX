# CIPHERVAULT — Secure, Resilient and Traceable Examination Ecosystem

Part of the **BLUENEX** repository (`BLUENEX/GHOST-PAPER/`).

## Stack
- **Frontend:** React, TypeScript, Vite, Tailwind CSS (`frontend/`)
- **Backend:** Python FastAPI (`backend/`)
- **Auth & Database:** Firebase Authentication (custom role claims) & Cloud Firestore (`firebase/`)
- **Security & Release:** Backend-only AES-256-GCM encryption, multi-trustee quorum approval, and signed offline examination-centre validation

## Team Module Ownership
- **Member 1 (Integration Lead):** Core RBAC, Firebase Auth integration, API contracts, frontend shell, `admin` routes
- **Member 2:** `backend/app/modules/paper_engine/`
- **Member 3:** `backend/app/modules/security/`
- **Member 4:** `backend/app/modules/ai_leak/` and `backend/app/modules/offline/`
