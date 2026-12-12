from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, model_validator


class VaultSealRequest(BaseModel):
    paper_id: str = Field(..., min_length=1, max_length=64)
    exam_id: str = Field(..., min_length=1, max_length=64)
    quorum_threshold: int = Field(default=3, ge=3, le=5)
    total_trustees: int = Field(default=5, ge=3, le=10)


class TrusteeApprovalRequest(BaseModel):
    paper_id: str = Field(..., min_length=1, max_length=64)
    exam_id: str = Field(..., min_length=1, max_length=64)
    trustee_id: str | None = Field(default=None, min_length=1, max_length=128)
    approved: bool
    reason: str | None = Field(default=None, max_length=500)

    @model_validator(mode="after")
    def require_rejection_reason(self) -> "TrusteeApprovalRequest":
        if not self.approved:
            if not self.reason or len(self.reason.strip()) < 3:
                raise ValueError(
                    "A rejection reason (minimum 3 characters) is required when rejecting paper release."
                )
        return self


class QuorumStatusResponse(BaseModel):
    paper_id: str
    exam_id: str
    required_approvals: int = Field(..., ge=3, le=5)
    current_approvals: int = Field(..., ge=0)
    distinct_trustee_ids: list[str] = Field(default_factory=list)
    quorum_met: bool
    status: Literal["sealed", "pending_approvals", "quorum_met", "released", "rejected"]


class ReleaseAuthorizationResponse(BaseModel):
    """Backend-only release decision. Raw encryption keys and key shares are never exposed."""

    paper_id: str
    exam_id: str
    authorized: bool
    quorum_met: bool
    audit_hash: str | None = None
    released_at_utc: datetime | None = None


class TrusteeDecisionItem(BaseModel):
    paper_id: str
    exam_id: str
    approved: bool
    reason: str | None = None
    decided_at_utc: datetime
    paper_status: Literal["sealed", "pending_approvals", "quorum_met", "released", "rejected"]


class PendingApprovalPaperItem(BaseModel):
    """Trustee-safe paper summary awaiting quorum (never includes plaintext questions or keys)."""

    paper_id: str
    exam_id: str
    status: Literal["sealed", "pending_approvals", "quorum_met", "released", "rejected"]
    required_approvals: int = Field(..., ge=3, le=5)
    current_approvals: int = Field(..., ge=0)
    total_trustees: int = Field(..., ge=3)
    distinct_trustee_ids: list[str] = Field(default_factory=list)
    quorum_met: bool
    audit_hash: str | None = None
    released_at_utc: datetime | None = None
    my_decision: TrusteeDecisionItem | None = None


class PendingApprovalsListResponse(BaseModel):
    total_papers: int
    papers: list[PendingApprovalPaperItem]


class TrusteeDecisionHistoryResponse(BaseModel):
    trustee_uid: str
    total_decisions: int
    decisions: list[TrusteeDecisionItem]


class DualBossUnlockRequest(BaseModel):
    encrypted_code: str = Field(..., min_length=64, max_length=128)


class DualBossStatusResponse(BaseModel):
    status: Literal["PENDING_SECOND_BOSS", "UNLOCKED", "LOCKED"]
    firewall_session_id: str | None = None
    expires_at_utc: datetime | None = None
    remaining_seconds: int = 0
    message: str


class SplitPaperRequest(BaseModel):
    firewall_session_id: str = Field(..., min_length=1, max_length=128)
    paper_id: str = Field(..., min_length=1, max_length=64)
    title: str | None = Field(default=None, max_length=200)
    pages: list[str] | None = None
    pdf_base64: str | None = Field(default=None, max_length=25_000_000)
    decoy_count: int = Field(default=2, ge=1, le=10)


class SplitPaperResponse(BaseModel):
    status: Literal["SPLIT_AND_DISTRIBUTED"]
    paper_id: str
    real_pages_count: int
    decoy_papers_count: int
    total_shards_stored: int
    node_distribution: dict[str, int]


class CombineShardsRequest(BaseModel):
    firewall_session_id: str = Field(..., min_length=1, max_length=128)
    paper_id: str = Field(..., min_length=1, max_length=64)


class CombineShardsResponse(BaseModel):
    status: Literal["COMBINED_UNVERIFIED"]
    bundle_id: str
    paper_id: str
    nodes_queried: int
    total_shards_fetched: int
    decrypted_count: int
    decryption_failures_count: int


class VerifyShardsRequest(BaseModel):
    firewall_session_id: str = Field(..., min_length=1, max_length=128)
    bundle_id: str = Field(..., min_length=1, max_length=128)


class VerifyShardsResponse(BaseModel):
    status: Literal["VERIFIED_AUTHENTIC"]
    paper_id: str
    title: str
    format: Literal["json", "pdf"] = "json"
    total_pages: int
    verified_pages_count: int
    filtered_decoys_count: int
    rejected_shards: list[dict[str, object]]
    page_provenance: list[dict[str, object]]
    pages: list[str]
    pdf_base64: str | None = None
    answer_key_included: bool = False
