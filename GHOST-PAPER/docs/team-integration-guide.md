# CIPHERVAULT — Team Integration Guide

## Golden Rule: One Repository, One Backend, One Frontend
All four team members **must** integrate into the single FastAPI backend at `GHOST-PAPER/backend/app/main.py` and the single React frontend at `GHOST-PAPER/frontend/`.
- **Do NOT** create separate websites, separate React apps, or separate FastAPI servers.
- **Do NOT** create duplicate module folders outside `GHOST-PAPER/backend/app/modules/`.
- **Do NOT** modify `app/core/dependencies.py`, `app/core/roles.py`, or `app/contracts/*.py` without coordinating with Member 1 (Integration Lead).

---

## Member 1 — Main Integration & Core Foundation
- **Owns:** `app/main.py`, `app/core/*`, `app/api/router.py`, `app/api/routes/health.py`, `app/api/routes/admin.py`, `app/contracts/*`, `frontend/`, `firebase/`.
- **Provides:** Firebase ID-token authentication, 5-role RBAC dependencies (`require_roles`, `enforce_centre_scope`), consistent JSON error handling, safe logging, and OpenAPI contracts.

---

## Member 2 — `paper_engine` (`backend/app/modules/paper_engine/`)
- **Files:**
  - `schemas.py` — Student-safe MCQ records vs confidential answer-key models, validation reports
  - `model_loader.py` — Lazy Hugging Face T5 loader for `Avinash250325/T5BaseQuestionGeneration`
  - `dataset_loader.py` — Read-only archive loader for all 33 sets in `GHOST_PAPER_All_33_Sets.zip` (marks `Set_23` as original)
  - `validator.py` — Duplicate option/ID/stem checks and structural validation
  - `generator.py` — Constrained 90-question selector (10 topics × 9, 3 Easy/Medium/Hard, max 6/setter)
  - `repository.py` — Thread-safe store separating student papers from confidential answer keys
  - `watermarker.py` — Per-centre traceable watermarking (placeholder awaiting watermarking logic)
- **Route integration:** `backend/app/api/routes/paper_engine.py` (`/api/v1/papers/sets`, `/validate`, `/generate`, `/model/status`, `/ml-stem`, `/{paper_id}/preview`, `/{paper_id}/metadata`, `/{paper_id}/answer-key`, `/{paper_id}`, `/watermark`)
- **Environment variables for T5 ML model (`backend/.env`):**
  - `HF_MODEL_NAME=Avinash250325/T5BaseQuestionGeneration`
  - `ENABLE_ML_MODEL_DOWNLOAD=false` (set to `true` only when `transformers`, `torch`, and `sentencepiece` are installed and weight download is desired)
  - `HF_TOKEN=` (optional Hugging Face access token if gated)
  - `PAPER_ARCHIVE_PATH=` (optional override for `GHOST_PAPER_All_33_Sets.zip`)
- **Required business constraints enforced:**
  1. Treat `Confidential_Answer_Key.csv` and generated `answer_keys` as strictly confidential (`/answer-key` restricted to `super_admin` and `question_setter` only).
  2. Enforce **90-question** examination papers (`total_questions = 90`), **9 per topic** across 10 topics, **3 Easy / 3 Medium / 3 Hard** per topic, and **maximum 6 per setter**.
  3. Reject incomplete pools without fabricating questions or answer keys (`422 Unprocessable Content`).

---

## Member 3 — `security` (`backend/app/modules/security/`)
- **Files owned:**
  - `aes_gcm.py` — AES-256-GCM authenticated encryption & decryption with unique 96-bit nonces and AAD binding (`paper_id`, `exam_id`, `centre_id`)
  - `key_vault.py` — Backend-only DEK/KEK wrapping and centre credential management (keys never leave the backend)
  - `trustee_quorum.py` — Multi-trustee approval state machine
  - `audit_logger.py` — Tamper-evident hash-chained audit logging
- **Route integration:** `backend/app/api/routes/security.py` (`/api/v1/security/*`)
- **Required business & security constraints:**
  1. Encrypt all sealed papers using **AES-256-GCM** exclusively on the backend.
  2. Enforce a **minimum 3 of 5 distinct trustees** quorum (`quorum_threshold >= 3`, `total_trustees = 5`) before release authorization succeeds. Reject duplicate votes from the same `trustee_id` (`actor.uid` from verified token).
  3. Manage **centre credentials** (public keys / device bindings) so only authorized centres can verify release bundles.
  4. Gate **secure release** (`POST /api/v1/security/release/{paper_id}`) on `quorum_met == True` and valid exam window.
  5. Record every seal, approval, rejection, and release event in a **tamper-evident audit log** (SHA-256 hash chain) and never return raw keys/shares in any response.

---

## Member 4 — `ai_leak` & `offline` (`backend/app/modules/ai_leak/` and `backend/app/modules/offline/`)
- **Files owned (`ai_leak/`):**
  - `detector.py` — OCR extraction (images/PDFs) and semantic similarity matching against question bank
  - `fingerprint.py` — Per-centre watermark/fingerprint registration and lookup
  - `investigator.py` — Leak investigation workflow & confidence scoring (`LeakTraceReportResponse`)
- **Files owned (`offline/`):**
  - `bundle_builder.py` — Builds centre-bound offline authorization bundles after Member 3's release authorization
  - `release_validator.py` — Validates exam time-window, centre ID, and non-revocation
  - `centre_verifier.py` — Verifies compact signed offline authorization payloads
- **Route integration:**
  - `backend/app/api/routes/ai_leak.py` (`/api/v1/ai-leak/fingerprints`, `/api/v1/ai-leak/scan`)
  - `backend/app/api/routes/offline.py` (`/api/v1/offline/bundle`, `/api/v1/offline/verify`)
- **Required technical constraints:**
  1. Support **OCR + semantic matching** and **fingerprint matching** to identify leaked questions and attribute candidate `centre_id` sources with calibrated `confidence_score` (`0.0..1.0`).
  2. Keep **signed offline authorization payloads <= 200 bytes** (`MAX_OFFLINE_SIGNED_PAYLOAD_BYTES = 200` in `offline_contracts.py`) so bundles remain compact for constrained/QR/offline centre verification.
  3. Enforce `enforce_centre_scope` and cryptographic signature + time-window checks before returning `CentreReleaseVerdictResponse`.

---

## Local Development Workflow for All Members
1. Activate `GHOST-PAPER/backend/.venv`.
2. Run tests before and after changes: `pytest` inside `GHOST-PAPER/backend/`.
3. Run the unified API locally: `uvicorn app.main:app --reload` from `GHOST-PAPER/backend/`.
4. Keep all secrets out of Git (`.env` and credential JSONs are ignored by `GHOST-PAPER/.gitignore`).
