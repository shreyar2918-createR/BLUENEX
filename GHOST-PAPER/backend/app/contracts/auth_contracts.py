from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.core.roles import UserRole

NormalRegistrationRole = Literal[
    "question_setter",
    "trustee",
    "examination_centre",
    "investigation_team",
]


def _validate_strong_password(value: str) -> str:
    has_upper = any(ch.isupper() for ch in value)
    has_lower = any(ch.islower() for ch in value)
    has_digit = any(ch.isdigit() for ch in value)
    if not (has_upper and has_lower and has_digit):
        raise ValueError(
            "Password must contain at least one uppercase letter, one lowercase letter, and one digit."
        )
    return value


class AuthRegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=8, max_length=128)
    full_name: str | None = Field(default=None, max_length=120)

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        return _validate_strong_password(value)


class PendingRegisterRequest(BaseModel):
    """Normal user registration routed for dual Super Admin review."""

    model_config = ConfigDict(extra="forbid")

    full_name: str = Field(..., min_length=2, max_length=120)
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=8, max_length=128)
    requested_role: NormalRegistrationRole
    organization: str = Field(..., min_length=2, max_length=160)
    supporting_info: str = Field(..., min_length=2, max_length=500)
    centre_id: str | None = Field(default=None, min_length=1, max_length=64)

    @field_validator("password")
    @classmethod
    def validate_password_strength(cls, value: str) -> str:
        return _validate_strong_password(value)


class PendingRegisterResponse(BaseModel):
    request_id: str
    uid: str
    email: str
    full_name: str
    requested_role: UserRole
    organization: str
    approval_status: Literal["pending", "approved", "rejected"]
    authenticated: bool = False
    message: str


class RegistrationStatusCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)


class RegistrationStatusCheckResponse(BaseModel):
    request_id: str
    email: str
    requested_role: UserRole
    approval_status: Literal["pending", "approved", "rejected"]
    approvals_count: int
    required_approvals: int = 2
    rejection_reason: str | None = None
    notification_message: str


class AuthLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)


class SuperAdminLoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)
    admin_code: str = Field(..., min_length=4, max_length=128)


class AuthUserPayload(BaseModel):
    uid: str
    email: str
    role: UserRole
    centre_id: str | None = None
    active: bool = True
    admin_slot: int | None = None
    approval_status: Literal["pending", "approved", "rejected"] = "approved"
    expires_at_utc: datetime | None = None


class AuthSessionResponse(BaseModel):
    authenticated: bool
    user: AuthUserPayload
    access_token: str | None = None
    token_type: str = "bearer"
    expires_at_utc: datetime


class AuthLogoutResponse(BaseModel):
    authenticated: bool = False
    message: str
