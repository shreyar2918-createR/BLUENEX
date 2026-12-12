from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, model_validator

from app.core.api_keys import ApiKeyScope
from app.core.roles import UserRole

ExamLifecycleStatus = Literal["scheduled", "ready", "active", "completed", "cancelled"]


class HealthResponse(BaseModel):
    status: str
    service: str
    environment: str
    firebase_configured: bool
    firebase_initialized: bool


class ErrorResponse(BaseModel):
    error_code: str
    message: str
    detail: Any = None
    timestamp_utc: datetime


class UserRoleAssignRequest(BaseModel):
    uid: str = Field(..., min_length=1, max_length=128)
    role: UserRole
    centre_id: str | None = Field(default=None, min_length=1, max_length=64)


class UserProfileResponse(BaseModel):
    uid: str
    email: str
    role: UserRole
    centre_id: str | None = None
    active: bool = True
    admin_slot: int | None = None
    approval_status: Literal["pending", "approved", "rejected"] = "approved"
    full_name: str | None = None
    organization: str | None = None


class AdminDecisionRecord(BaseModel):
    admin_uid: str
    admin_slot: int | None = None
    approved: bool
    reason: str | None = None
    decided_at_utc: datetime


class RegistrationApprovalItem(BaseModel):
    request_id: str
    uid: str
    email: str
    full_name: str
    requested_role: UserRole
    organization: str
    supporting_info: str
    centre_id: str | None = None
    status: Literal["pending", "approved", "rejected"]
    approvals_count: int
    required_approvals: int = 2
    decisions: list[AdminDecisionRecord] = Field(default_factory=list)
    rejection_reason: str | None = None
    notification_message: str
    created_at_utc: datetime


class DualAdminDecisionRequest(BaseModel):
    approved: bool
    reason: str | None = Field(default=None, max_length=500)
    admin_code: str | None = Field(default=None, min_length=4, max_length=128)

    @model_validator(mode="after")
    def validate_rejection_reason(self) -> "DualAdminDecisionRequest":
        if not self.approved and (not self.reason or len(self.reason.strip()) < 3):
            raise ValueError("A rejection reason (minimum 3 characters) is required when rejecting.")
        return self


class ExamCreateRequest(BaseModel):
    exam_id: str = Field(..., min_length=1, max_length=64)
    title: str = Field(..., min_length=1, max_length=200)
    subject_code: str = Field(..., min_length=1, max_length=32)
    scheduled_start_utc: datetime
    scheduled_end_utc: datetime
    required_trustee_quorum: int = Field(default=3, ge=3, le=5)
    paper_id: str | None = Field(default=None, min_length=1, max_length=64)
    assigned_centre_ids: list[str] = Field(default_factory=list)
    release_delay_seconds: int = Field(default=0, ge=0, le=86400)


class ExamStatusResponse(BaseModel):
    exam_id: str
    title: str
    subject_code: str
    status: ExamLifecycleStatus
    scheduled_start_utc: datetime
    scheduled_end_utc: datetime
    required_trustee_quorum: int
    paper_id: str | None = None
    assigned_centre_ids: list[str] = Field(default_factory=list)
    release_delay_seconds: int = 0


class ExamStatusUpdateRequest(BaseModel):
    status: ExamLifecycleStatus


class ExamAssignCentresRequest(BaseModel):
    paper_id: str = Field(..., min_length=1, max_length=64)
    centre_ids: list[str] = Field(..., min_length=1)


class AuditLogEntry(BaseModel):
    log_id: str
    timestamp_utc: datetime
    actor_uid: str
    actor_role: UserRole
    action: str
    resource_id: str
    outcome: str
    integrity_hash: str | None = None


class ApiKeyMetadataResponse(BaseModel):
    key_id: str
    scope: ApiKeyScope
    description: str
    key_prefix: str
    active: bool
    created_at_utc: datetime
    revoked_at_utc: datetime | None = None
    last_used_at_utc: datetime | None = None


class ApiKeyRotateRequest(BaseModel):
    scope: ApiKeyScope


class ApiKeyRotateResponse(BaseModel):
    metadata: ApiKeyMetadataResponse
    api_key: str
    warning: str = "Store this rotated API key securely now; it will not be shown again."


class ApiKeyRevokeResponse(BaseModel):
    key_id: str
    scope: ApiKeyScope
    active: bool
    revoked_at_utc: datetime | None = None
