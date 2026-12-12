import base64
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from app.modules.paper_engine.schemas import PaperQuestionRecord


MAX_OFFLINE_SIGNED_PAYLOAD_BYTES = 200


class OfflineBundleRequest(BaseModel):
    paper_id: str = Field(..., min_length=1, max_length=64)
    exam_id: str = Field(..., min_length=1, max_length=64)
    centre_id: str = Field(..., min_length=1, max_length=64)
    centre_key_id: str | None = Field(default=None, max_length=64)


class OfflineBundleManifest(BaseModel):
    bundle_id: str
    paper_id: str
    exam_id: str
    centre_id: str
    valid_from_utc: datetime
    valid_until_utc: datetime
    payload_sha256: str = Field(..., min_length=64, max_length=64)
    signed_payload_b64: str = Field(..., min_length=1)
    payload_byte_length: int = Field(..., ge=1, le=MAX_OFFLINE_SIGNED_PAYLOAD_BYTES)
    signature_b64: str = Field(..., min_length=1)


class CentreReleaseVerifyRequest(BaseModel):
    bundle_id: str = Field(..., min_length=1, max_length=64)
    centre_id: str = Field(..., min_length=1, max_length=64)
    signed_payload_b64: str = Field(..., min_length=1)
    challenge_nonce: str = Field(..., min_length=8, max_length=128)
    signature_b64: str = Field(..., min_length=1)

    @field_validator("signed_payload_b64")
    @classmethod
    def validate_signed_payload_size(cls, value: str) -> str:
        try:
            raw = base64.b64decode(value, validate=True)
        except Exception as exc:
            raise ValueError("signed_payload_b64 must be valid base64") from exc
        if len(raw) == 0 or len(raw) > MAX_OFFLINE_SIGNED_PAYLOAD_BYTES:
            raise ValueError(
                f"Decoded signed payload must be between 1 and {MAX_OFFLINE_SIGNED_PAYLOAD_BYTES} bytes"
            )
        return value


class CentreReleaseVerdictResponse(BaseModel):
    bundle_id: str
    centre_id: str
    valid: bool
    validity_status: Literal[
        "valid",
        "expired",
        "not_yet_valid",
        "invalid_signature",
        "wrong_centre",
        "revoked",
    ]
    verification_result: str
    reason: str
    verified_at_utc: datetime


class CentreExamAssignmentItem(BaseModel):
    exam_id: str
    title: str
    subject_code: str
    exam_status: Literal["scheduled", "ready", "active", "completed", "cancelled"]
    scheduled_start_utc: datetime
    scheduled_end_utc: datetime
    paper_id: str | None = None
    quorum_met: bool = False
    paper_released: bool = False
    window_open: bool = False
    availability_note: str


class CentreNotificationItem(BaseModel):
    timestamp_utc: datetime
    level: Literal["info", "success", "warning", "error"]
    title: str
    message: str


class CentreDashboardResponse(BaseModel):
    centre_id: str
    assigned_exams: list[CentreExamAssignmentItem]
    recent_verifications: list[CentreReleaseVerdictResponse]
    notifications: list[CentreNotificationItem]


class CentrePaperDownloadResponse(BaseModel):
    """Centre-delivered student-safe paper (never contains answer keys or encryption keys)."""

    paper_id: str
    exam_id: str | None = None
    centre_id: str
    question_count: int
    paper_sha256: str
    watermark_sha256: str | None = None
    questions: list[PaperQuestionRecord]
    answer_key_included: bool = False
    downloaded_at_utc: datetime
