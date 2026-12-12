# API Contracts (v1)

Base prefix: `/api/v1`. All endpoints except `/api/v1/health` require `Authorization: Bearer <Firebase ID Token>`.

## Common Error Contract (`ErrorResponse`)
All HTTP errors (`401`, `403`, `422`, `501`, `503`, `500`) return:
```json
{
  "error_code": "VALIDATION_ERROR",
  "message": "Request validation failed",
  "detail": [{ "loc": ["body", "field"], "msg": "...", "type": "..." }],
  "timestamp_utc": "2026-12-10T13:30:00Z"
}
```

---

## 1. Health & Administration (`admin_contracts.py`)
- **`GET /api/v1/health`** (Public)
  - Response: `HealthResponse` (`status`, `service`, `environment`, `firebase_configured`, `firebase_initialized`)
- **`POST /api/v1/admin/users/role`** (`super_admin`)
  - Request: `UserRoleAssignRequest` (`uid`, `role`, optional `centre_id`)
  - Response: `UserProfileResponse` (`uid`, `email`, `role`, `centre_id`, `active`)
- **`POST /api/v1/admin/exams`** (`super_admin`)
  - Request: `ExamCreateRequest` (`exam_id`, `title`, `subject_code`, `scheduled_start_utc`, `scheduled_end_utc`, `required_trustee_quorum` in `3..5`)
  - Response: `ExamStatusResponse`
- **`GET /api/v1/admin/audit-logs`** (`super_admin`, `investigation_team`)
  - Response: `list[AuditLogEntry]` (`log_id`, `timestamp_utc`, `actor_uid`, `actor_role`, `action`, `resource_id`, `outcome`, `integrity_hash`)

---

## 2. Paper Generation & Validation (`paper_engine_contracts.py`)
- **`GET /api/v1/papers/sets`** (`super_admin`, `question_setter`, `trustee`, `investigation_team`)
  - Response: `ArchiveSetListResponse` (`total_sets`, `original_set_id`, `sets: list[ArchiveSetMetadata]` — excludes answer keys)
- **`GET /api/v1/papers/sets/{set_id}/metadata`** (`super_admin`, `question_setter`, `trustee`, `investigation_team`)
  - Response: `PaperMetadataResponse` (topic distribution, SHA-256, `has_answer_key`)
- **`GET /api/v1/papers/sets/{set_id}`** (All authenticated roles)
  - Response: `StudentPaperResponse` (90 MCQ records without `correct_option`/`explanation`, plus `PaperValidationReport`)
- **`GET /api/v1/papers/model/status`** (`super_admin`, `question_setter`)
  - Response: `T5ModelStatusResponse` (`model_name`, `transformers_installed`, `torch_installed`, `download_enabled`, `loaded`, `device`, `fallback_reason`)
- **`POST /api/v1/papers/ml-stem`** (`super_admin`, `question_setter`)
  - Request: `T5StemGenerateRequest` (`context`, `difficulty`, `qtype`, optional `answer`, `max_length`, `num_beams`)
  - Response: `T5StemGenerateResponse` (returns HTTP `503` when `ENABLE_ML_MODEL_DOWNLOAD=false` or ML runtime packages are unavailable)
- **`POST /api/v1/papers/validate`** (`super_admin`, `question_setter`, `trustee`, `investigation_team`)
  - Request: `PaperValidateRequest` (`set_id`, `paper_id`, or `questions` + optional `answer_keys`)
  - Response: `PaperValidationReport` (`valid`, duplicate counts, invalid options/answers, `checks`, `subject_matter_verified: false`, disclaimer)
- **`POST /api/v1/papers/generate`** (`question_setter`, `super_admin`)
  - Request: `PaperGenerateRequest`
    - `exam_id`, `subject_code`, `total_marks > 0`
    - `topic_distribution: dict[str, int]` (each topic `1..9`, sum equals `total_questions`, default `90`)
    - `setter_ids: list[str]` (`len(setter_ids) * max_questions_per_setter >= total_questions`, default `max_questions_per_setter = 6`)
    - `difficulty_distribution` (optional `{"easy": int, "medium": int, "hard": int}` summing to `total_questions`)
    - `question_pool: list[QuestionBankEntry] | None` (required for real constrained generation with `difficulty` and `setter_id` metadata; returns HTTP `422` if omitted or insufficient)
    - `seed: int | None` (optional deterministic RNG seed)
  - Response: `PaperDraftResponse` (`paper_id`, `exam_id`, `version`, `status`, `validation_status`, `total_questions`, `topic_distribution`, `setter_distribution`, `difficulty_distribution`, `paper_sha256`, `questions`, `validation` — strictly excludes answer keys)
- **`GET /api/v1/papers/{paper_id}/metadata`** (All authenticated roles)
  - Response: `PaperMetadataResponse`
- **`GET /api/v1/papers/{paper_id}/preview?limit=10`** (All authenticated roles)
  - Response: `PaperPreviewResponse` (`answer_key_included: false`)
- **`GET /api/v1/papers/{paper_id}/answer-key`** (`super_admin`, `question_setter` ONLY — returns `403` to `examination_centre`, `trustee`, and `investigation_team`)
  - Response: `ConfidentialAnswerKeyResponse` (`confidential: true`, `answer_keys`)
- **`GET /api/v1/papers/{paper_id}`** (All authenticated roles)
  - Response: `StudentPaperResponse` (`answer_key_included: false`)
- **`POST /api/v1/papers/watermark`** (`question_setter`, `super_admin`)
  - Request: `WatermarkEmbedRequest` (`paper_id`, `centre_ids`)
  - Response: `SealPaperResponse` (`paper_id`, `exam_id`, `sealed_sha256` [64 chars], `centre_count`, `status`) — returns `501` (reserved)

---

## 3. Paper Security & Release (`security_contracts.py` — Member 3)
- **`POST /api/v1/security/seal`** (`question_setter`, `super_admin`)
  - Request: `VaultSealRequest` (`paper_id`, `exam_id`, `quorum_threshold` `3..5`, `total_trustees` `3..10`)
  - Response: `QuorumStatusResponse` (`paper_id`, `exam_id`, `required_approvals`, `current_approvals`, `distinct_trustee_ids`, `quorum_met`, `status`)
- **`POST /api/v1/security/approve`** (`trustee`)
  - Request: `TrusteeApprovalRequest` (`paper_id`, `exam_id`, optional `trustee_id` which must match token `uid` if provided, `approved`, optional `reason`)
  - Response: `QuorumStatusResponse`
- **`GET /api/v1/security/quorum/{paper_id}`** (`trustee`, `super_admin`)
  - Response: `QuorumStatusResponse`
- **`POST /api/v1/security/release/{paper_id}`** (`trustee`, `super_admin`)
  - Response: `ReleaseAuthorizationResponse` (`paper_id`, `exam_id`, `authorized`, `quorum_met`, `audit_hash`, `released_at_utc`) — **never exposes keys or plaintext**

---

## 4. AI Leak Detection (`ai_leak_contracts.py` — Member 4)
- **`POST /api/v1/ai-leak/fingerprints`** (`question_setter`, `super_admin`)
  - Request: `FingerprintRegisterRequest` (`paper_id`, `centre_id`, `variant_hash` [16..128 chars], optional `embedding_version`)
  - Response: `FingerprintRegisterResponse` (`registered`, `paper_id`, `centre_id`)
- **`POST /api/v1/ai-leak/scan`** (`investigation_team`, `super_admin`)
  - Request: `LeakScanRequest` (`exam_id`, `document_name`, `document_mime_type`, at least one of `suspected_text` or 64-char `document_sha256`, optional `source_label`)
  - Response: `LeakTraceReportResponse` (`scan_id`, `exam_id`, `document_name`, `investigation_status`, `leak_detected`, `matches: list[LeakMatchItem]`)

---

## 5. Offline Verification (`offline_contracts.py` — Member 4)
- **`POST /api/v1/offline/bundle`** (`examination_centre` [centre-scoped], `super_admin`)
  - Request: `OfflineBundleRequest` (`paper_id`, `exam_id`, `centre_id`, optional `centre_key_id`)
  - Response: `OfflineBundleManifest` (`bundle_id`, `paper_id`, `exam_id`, `centre_id`, `valid_from_utc`, `valid_until_utc`, `payload_sha256`, `signed_payload_b64`, `payload_byte_length` `1..200`, `signature_b64`)
- **`POST /api/v1/offline/verify`** (`examination_centre` [centre-scoped], `super_admin`)
  - Request: `CentreReleaseVerifyRequest` (`bundle_id`, `centre_id`, `signed_payload_b64` [decoded <= 200 bytes], `challenge_nonce` >= 8 chars, `signature_b64`)
  - Response: `CentreReleaseVerdictResponse` (`bundle_id`, `centre_id`, `valid`, `validity_status`, `verification_result`, `reason`, `verified_at_utc`)
