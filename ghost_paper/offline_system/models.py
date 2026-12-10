"""Data models for the GHOST PAPER offline question-paper package and auth system."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class Question(BaseModel):
    """Represents a single exam question inside a question paper."""

    question_id: str = Field(..., min_length=1, description="Unique identifier for the question")
    section: str = Field(default="A", description="Exam section label")
    text: str = Field(..., min_length=1, description="Question prompt text")
    marks: float = Field(default=1.0, gt=0, description="Marks allocated to the question")
    options: Optional[list[str]] = Field(default=None, description="Optional MCQ choices")
    metadata: dict[str, Any] = Field(default_factory=dict)


class QuestionPaper(BaseModel):
    """Plaintext question paper structure before encryption."""

    exam_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=1)
    subject: str = Field(..., min_length=1)
    duration_minutes: int = Field(..., gt=0)
    questions: list[Question] = Field(..., min_length=1)
    metadata: dict[str, Any] = Field(default_factory=dict)


class AuthTokenPayload(BaseModel):
    """Signed authorization claims binding an exam package to an exam centre."""

    token_id: str = Field(..., min_length=1)
    exam_id: str = Field(..., min_length=1)
    centre_id: str = Field(..., min_length=1)
    issued_at: datetime
    expires_at: datetime
    allowed_window_start: Optional[datetime] = None
    allowed_window_end: Optional[datetime] = None
    package_sha256: Optional[str] = Field(
        default=None,
        description="Optional SHA-256 hex digest binding this token to a specific package",
    )


class SignedAuthToken(BaseModel):
    """Ed25519-signed authorization token."""

    payload: AuthTokenPayload
    signature_b64: str = Field(..., min_length=1, description="Base64url Ed25519 signature")
    algorithm: str = Field(default="Ed25519")


class EncryptedPackage(BaseModel):
    """AES-256-GCM encrypted offline question-paper package (.ghostpkg)."""

    format_version: str = Field(default="1.0")
    package_id: str = Field(..., min_length=1)
    exam_id: str = Field(..., min_length=1)
    centre_id: str = Field(..., min_length=1)
    created_at: datetime
    algorithm: str = Field(default="AES-256-GCM")
    nonce_b64: str = Field(..., min_length=1)
    ciphertext_b64: str = Field(..., min_length=1)
    package_sha256: str = Field(..., min_length=64, max_length=64)
    package_signature_b64: Optional[str] = Field(
        default=None,
        description="Optional Ed25519 signature over package_sha256 by the exam authority",
    )


class ValidationStatus(str, Enum):
    """Machine-readable status codes returned by OfflinePackageValidator."""

    VALID = "VALID"
    INVALID_TOKEN_SIGNATURE = "INVALID_TOKEN_SIGNATURE"
    TOKEN_EXPIRED = "TOKEN_EXPIRED"
    TOKEN_NOT_YET_VALID = "TOKEN_NOT_YET_VALID"
    OUTSIDE_EXAM_WINDOW = "OUTSIDE_EXAM_WINDOW"
    CENTRE_ID_MISMATCH = "CENTRE_ID_MISMATCH"
    EXAM_ID_MISMATCH = "EXAM_ID_MISMATCH"
    PACKAGE_INTEGRITY_FAILED = "PACKAGE_INTEGRITY_FAILED"
    INVALID_PACKAGE_SIGNATURE = "INVALID_PACKAGE_SIGNATURE"
    DECRYPTION_FAILED = "DECRYPTION_FAILED"


class ValidationResult(BaseModel):
    """Outcome of offline package and authorization token verification."""

    valid: bool
    status_code: ValidationStatus
    reason: str
    centre_id: str
    exam_id: str
    package_id: str
    validated_at: datetime
    paper: Optional[QuestionPaper] = None
