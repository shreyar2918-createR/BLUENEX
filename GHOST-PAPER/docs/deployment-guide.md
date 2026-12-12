# CIPHERVAULT — Production & Preview Deployment Guide

This guide describes how to deploy CIPHERVAULT (`BLUENEX/GHOST-PAPER`) safely without committing secrets, private keys, or Firebase credentials to GitHub.

---

## 1. Prerequisites & Environment Secrets
1. Never commit `.env` or `*firebase-adminsdk*.json` (protected by `GHOST-PAPER/.gitignore`).
2. Copy and configure:
   - `GHOST-PAPER/backend/.env.example` -> `GHOST-PAPER/backend/.env`
   - `GHOST-PAPER/frontend/.env.example` -> `GHOST-PAPER/frontend/.env`

### Required Backend Production Variables
| Variable | Purpose |
|---|---|
| `APP_ENV=production` | Enables strict CORS wildcard filtering, `Secure` cookies, and production key guards |
| `ALLOWED_ORIGINS` | Comma-separated exact HTTPS origin(s) of the deployed frontend (never `*`) |
| `SESSION_SECRET` | High-entropy 32+ byte secret for HMAC-SHA256 session cookies & tokens |
| `MASTER_KEK_SECRET` | High-entropy 32+ byte backend key encryption key for SQLite at-rest encryption & paper vault wrapping (keep immutable once data is persisted) |
| `DATABASE_PATH` | Persistent writable SQLite path (e.g., `/app/data/ghost_paper.db`) |
| `FIREBASE_PROJECT_ID` / `FIREBASE_CREDENTIALS_PATH` | Firebase Admin SDK verification configuration |
| `DUAL_BOSS_API_KEY`, `SPLIT_STORE_API_KEY`, `COMBINE_API_KEY`, `VERIFY_API_KEY` | Member 3 stage API keys |
| `BOSS_1_CODE`, `BOSS_2_CODE` | 64-hex Dual-Boss master key shares (`ENC_B1_<hex>` / `ENC_B2_<hex>`) |

---

## 2. Database & Firebase Setup
- **SQLite WAL Persistence:** `DatabasePersistence` (`backend/app/core/database.py`) automatically initializes and runs `schema_migrations` (`v1`) on startup with AES-256-GCM at-rest encryption for sensitive tables. Mount a persistent disk at `/app/data` in container environments.
- **Firebase Rules & Indexes:**
  ```bash
  cd GHOST-PAPER/firebase
  firebase use <YOUR_FIREBASE_PROJECT_ID>
  firebase deploy --only firestore:rules,firestore:indexes
  ```

---

## 3. Cloud Deployment Options

### Option A — Vercel Frontend (`GHOST-PAPER/frontend`) + Render / Cloud Run Backend
1. **Frontend on Vercel:**
   - Root Directory: `GHOST-PAPER/frontend`
   - Framework Preset: `Vite` (Build: `npm run build`, Output: `dist`, SPA rewrites & security headers defined in `frontend/vercel.json`)
   - Environment Variables: `VITE_API_BASE_URL` (`https://<your-backend-domain>/api/v1`), plus `VITE_FIREBASE_API_KEY`, `VITE_FIREBASE_AUTH_DOMAIN`, `VITE_FIREBASE_PROJECT_ID`, `VITE_FIREBASE_STORAGE_BUCKET`, `VITE_FIREBASE_MESSAGING_SENDER_ID`, `VITE_FIREBASE_APP_ID`
   - Add your deployed Vercel domain (`<app>.vercel.app`) to **Firebase Console → Authentication → Settings → Authorized domains** and to backend `ALLOWED_ORIGINS`.

2. **Backend on Render Blueprint (`GHOST-PAPER/render.yaml`):**
   - Connect repository `shreyar2918-createR/BLUENEX` in Render Dashboard and select Blueprint `GHOST-PAPER/render.yaml` (`ghost-paper-api` with persistent disk `/app/data`).
   - Upload your Firebase Admin service-account JSON as a Render Secret File at `/etc/secrets/firebase-adminsdk.json` and set `FIREBASE_CREDENTIALS_PATH=/etc/secrets/firebase-adminsdk.json`.
   - Populate all `sync: false` secrets including `SUPER_ADMIN_1_*`, `SUPER_ADMIN_2_*` (`*_CODE_HASH` in `salt_hex:digest_hex` format), `SESSION_SECRET`, `MASTER_KEK_SECRET`, `BOSS_1_CODE`, `BOSS_2_CODE`, stage API keys, and exact HTTPS `ALLOWED_ORIGINS`.

### Option B — Containerized Cloud Run / Docker
**Backend:**
```bash
docker build -f GHOST-PAPER/backend/Dockerfile -t ghost-paper-api GHOST-PAPER
```
**Frontend:**
```bash
docker build -f GHOST-PAPER/frontend/Dockerfile \
  --build-arg VITE_API_BASE_URL=https://<your-backend-domain>/api/v1 \
  -t ghost-paper-web GHOST-PAPER/frontend
```

---

## 4. Verification Checklist After Deploy
1. `GET https://<backend>/api/v1/health` returns `{"status": "ok"}`.
2. Production API docs (`/docs`, `/openapi.json`) remain disabled (`404`) when `ENABLE_DOCS_IN_PRODUCTION=false`.
3. CORS preflight from exact `ALLOWED_ORIGINS` origin succeeds with `Access-Control-Allow-Credentials: true`.
4. Unauthenticated requests to `/api/v1/papers/sets` return `401`.
