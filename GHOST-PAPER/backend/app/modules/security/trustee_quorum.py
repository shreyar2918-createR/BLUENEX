"""Trustee quorum state machine and AES-256-GCM vault sealing."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Literal

from app.core.database import get_db
from app.core.roles import UserRole
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.security.aes_gcm import decrypt_aes_gcm, encrypt_aes_gcm
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.key_vault import get_key_vault

QuorumState = Literal["sealed", "pending_approvals", "quorum_met", "released", "rejected"]


@dataclass(frozen=True)
class TrusteeVoteRecord:
    trustee_uid: str
    approved: bool
    reason: str | None
    decided_at_utc: datetime


@dataclass
class SealedPaperVaultRecord:
    paper_id: str
    exam_id: str
    required_approvals: int
    total_trustees: int
    student_nonce_b64: str
    student_ciphertext_b64: str
    answer_key_nonce_b64: str | None = None
    answer_key_ciphertext_b64: str | None = None
    approvals: dict[str, TrusteeVoteRecord] = field(default_factory=dict)
    status: QuorumState = "sealed"
    audit_hash: str | None = None
    released_at_utc: datetime | None = None

    @property
    def distinct_approved_trustees(self) -> list[str]:
        return [tid for tid, vote in self.approvals.items() if vote.approved]

    @property
    def current_approvals(self) -> int:
        return len(self.distinct_approved_trustees)

    @property
    def quorum_met(self) -> bool:
        return self.current_approvals >= self.required_approvals


class TrusteeQuorumManager:
    """Enforces 3-of-5 (or configured 3..5) distinct trustee quorum prior to paper release."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._records: dict[str, SealedPaperVaultRecord] = {}

    def seal_paper(
        self,
        *,
        paper_id: str,
        exam_id: str,
        quorum_threshold: int,
        total_trustees: int,
        actor_uid: str,
        actor_role: UserRole,
    ) -> SealedPaperVaultRecord:
        if quorum_threshold < 3 or quorum_threshold > total_trustees:
            raise ValueError("quorum_threshold must be >= 3 and <= total_trustees.")

        repo = get_paper_repository()
        student_payload: dict[str, object] = {"paper_id": paper_id, "exam_id": exam_id}
        answer_key_payload: list[dict[str, object]] | None = None

        stored_paper = repo.get_generated_paper(paper_id)
        if stored_paper is not None:
            student_payload = {
                "paper_id": stored_paper.paper_id,
                "exam_id": stored_paper.exam_id,
                "paper_sha256": stored_paper.paper_sha256,
                "questions": [q.model_dump() for q in stored_paper.questions],
            }
            keys = repo.get_answer_keys(paper_id)
            if keys is not None:
                answer_key_payload = [k.model_dump() for k in keys]
        else:
            archive_set = repo.get_archive_set(paper_id)
            if archive_set is not None:
                student_payload = {
                    "paper_id": archive_set.metadata.set_id,
                    "exam_id": exam_id,
                    "paper_sha256": archive_set.metadata.student_paper_sha256,
                    "questions": [q.model_dump() for q in archive_set.questions],
                }
                answer_key_payload = [k.model_dump() for k in archive_set.answer_keys]

        dek = get_key_vault().provision_paper_key(
            paper_id,
            threshold=quorum_threshold,
            total_shares=total_trustees,
        )
        student_bytes = json.dumps(student_payload, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        s_nonce, s_ct = encrypt_aes_gcm(
            dek, student_bytes, f"seal:student:{paper_id}:{exam_id}".encode("utf-8")
        )

        ak_nonce: str | None = None
        ak_ct: str | None = None
        if answer_key_payload is not None:
            ak_bytes = json.dumps(
                answer_key_payload, sort_keys=True, separators=(",", ":")
            ).encode("utf-8")
            ak_nonce, ak_ct = encrypt_aes_gcm(
                dek, ak_bytes, f"seal:answer_key:{paper_id}:{exam_id}".encode("utf-8")
            )

        event = get_security_audit_logger().log_event(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="SECURITY_VAULT_SEAL",
            resource_id=f"{paper_id}:{exam_id}",
            outcome="allowed",
        )

        record = SealedPaperVaultRecord(
            paper_id=paper_id,
            exam_id=exam_id,
            required_approvals=quorum_threshold,
            total_trustees=total_trustees,
            student_nonce_b64=s_nonce,
            student_ciphertext_b64=s_ct,
            answer_key_nonce_b64=ak_nonce,
            answer_key_ciphertext_b64=ak_ct,
            status="sealed",
            audit_hash=event.integrity_hash,
        )
        with self._lock:
            self._records[paper_id] = record
        self._persist_record(record)
        return record

    @staticmethod
    def _persist_record(record: SealedPaperVaultRecord) -> None:
        get_db().save_item(
            "trustee_vault_records",
            record.paper_id,
            {
                "paper_id": record.paper_id,
                "exam_id": record.exam_id,
                "required_approvals": record.required_approvals,
                "total_trustees": record.total_trustees,
                "student_nonce_b64": record.student_nonce_b64,
                "student_ciphertext_b64": record.student_ciphertext_b64,
                "answer_key_nonce_b64": record.answer_key_nonce_b64,
                "answer_key_ciphertext_b64": record.answer_key_ciphertext_b64,
                "approvals": {
                    uid: {
                        "trustee_uid": vote.trustee_uid,
                        "approved": vote.approved,
                        "reason": vote.reason,
                        "decided_at_utc": vote.decided_at_utc.isoformat(),
                    }
                    for uid, vote in record.approvals.items()
                },
                "status": record.status,
                "audit_hash": record.audit_hash,
                "released_at_utc": record.released_at_utc.isoformat() if record.released_at_utc else None,
            },
            encrypt_at_rest=True,
        )

    def reload_from_db(self) -> None:
        rows = get_db().load_namespace("trustee_vault_records")
        with self._lock:
            self._records.clear()
            for pid, d in rows:
                approvals = {
                    uid: TrusteeVoteRecord(
                        trustee_uid=v["trustee_uid"],
                        approved=bool(v["approved"]),
                        reason=v.get("reason"),
                        decided_at_utc=datetime.fromisoformat(v["decided_at_utc"]),
                    )
                    for uid, v in d.get("approvals", {}).items()
                }
                self._records[pid] = SealedPaperVaultRecord(
                    paper_id=d["paper_id"],
                    exam_id=d["exam_id"],
                    required_approvals=int(d["required_approvals"]),
                    total_trustees=int(d["total_trustees"]),
                    student_nonce_b64=d["student_nonce_b64"],
                    student_ciphertext_b64=d["student_ciphertext_b64"],
                    answer_key_nonce_b64=d.get("answer_key_nonce_b64"),
                    answer_key_ciphertext_b64=d.get("answer_key_ciphertext_b64"),
                    approvals=approvals,
                    status=d["status"],
                    audit_hash=d.get("audit_hash"),
                    released_at_utc=datetime.fromisoformat(d["released_at_utc"])
                    if d.get("released_at_utc")
                    else None,
                )

    def record_approval(
        self,
        *,
        paper_id: str,
        exam_id: str,
        trustee_uid: str,
        approved: bool,
        reason: str | None = None,
    ) -> SealedPaperVaultRecord:
        now = datetime.now(timezone.utc)
        cleaned_reason = reason.strip() if reason and reason.strip() else None
        if not approved and (not cleaned_reason or len(cleaned_reason) < 3):
            raise ValueError("A rejection reason (minimum 3 characters) is required.")

        with self._lock:
            record = self._records.get(paper_id)
            if record is None:
                raise KeyError(f"Paper '{paper_id}' is not sealed in the security vault.")
            if record.exam_id != exam_id:
                raise ValueError(f"Exam ID mismatch for sealed paper '{paper_id}'.")
            if record.status == "released":
                raise ValueError(f"Paper '{paper_id}' has already been released.")
            if trustee_uid in record.approvals:
                raise ValueError(
                    f"Duplicate trustee vote rejected: trustee '{trustee_uid}' already voted."
                )

            record.approvals[trustee_uid] = TrusteeVoteRecord(
                trustee_uid=trustee_uid,
                approved=approved,
                reason=cleaned_reason,
                decided_at_utc=now,
            )
            rejections = sum(1 for v in record.approvals.values() if not v.approved)
            if not approved and (record.total_trustees - rejections) < record.required_approvals:
                record.status = "rejected"
            elif record.quorum_met:
                record.status = "quorum_met"
            else:
                record.status = "pending_approvals"
        self._persist_record(record)

        get_security_audit_logger().log_event(
            actor_uid=trustee_uid,
            actor_role=UserRole.TRUSTEE,
            action="SECURITY_TRUSTEE_APPROVAL" if approved else "SECURITY_TRUSTEE_REJECTION",
            resource_id=f"{paper_id}:{exam_id}",
            outcome="allowed" if approved else f"rejected:{cleaned_reason or 'no_reason'}",
        )
        return record

    def get_status(self, paper_id: str) -> SealedPaperVaultRecord:
        with self._lock:
            record = self._records.get(paper_id)
        if record is None:
            raise KeyError(f"Paper '{paper_id}' is not sealed in the security vault.")
        return record

    def list_sealed_papers(self) -> list[SealedPaperVaultRecord]:
        with self._lock:
            return list(self._records.values())

    def list_decisions_by_trustee(
        self, trustee_uid: str
    ) -> list[tuple[SealedPaperVaultRecord, TrusteeVoteRecord]]:
        with self._lock:
            results: list[tuple[SealedPaperVaultRecord, TrusteeVoteRecord]] = []
            for record in self._records.values():
                vote = record.approvals.get(trustee_uid)
                if vote is not None:
                    results.append((record, vote))
            results.sort(key=lambda pair: pair[1].decided_at_utc, reverse=True)
            return results

    def authorize_release(
        self,
        *,
        paper_id: str,
        actor_uid: str,
        actor_role: UserRole,
    ) -> SealedPaperVaultRecord:
        with self._lock:
            record = self._records.get(paper_id)
            if record is None:
                raise KeyError(f"Paper '{paper_id}' is not sealed in the security vault.")

            if record.status == "rejected":
                get_security_audit_logger().log_event(
                    actor_uid=actor_uid,
                    actor_role=actor_role,
                    action="SECURITY_RELEASE_DENIED",
                    resource_id=paper_id,
                    outcome="denied:paper_rejected_by_trustees",
                )
                raise PermissionError(
                    f"Paper '{paper_id}' was rejected by trustees and cannot be released."
                )

            if record.status == "released":
                raise ValueError(f"Paper '{paper_id}' has already been released.")

            if not record.quorum_met:
                get_security_audit_logger().log_event(
                    actor_uid=actor_uid,
                    actor_role=actor_role,
                    action="SECURITY_RELEASE_DENIED",
                    resource_id=paper_id,
                    outcome=f"denied:quorum_{record.current_approvals}_of_{record.required_approvals}",
                )
                raise PermissionError(
                    f"Trustee quorum not met ({record.current_approvals}/{record.required_approvals} approvals)."
                )

            quorum_indices = list(range(1, record.required_approvals + 1))
            dek = get_key_vault().reconstruct_from_quorum_indices(paper_id, quorum_indices)
            plaintext_student = decrypt_aes_gcm(
                dek,
                record.student_nonce_b64,
                record.student_ciphertext_b64,
                f"seal:student:{paper_id}:{record.exam_id}".encode("utf-8"),
            )
            digest = hashlib.sha256(plaintext_student).hexdigest()

            now = datetime.now(timezone.utc)
            event = get_security_audit_logger().log_event(
                actor_uid=actor_uid,
                actor_role=actor_role,
                action="SECURITY_RELEASE_AUTHORIZED",
                resource_id=f"{paper_id}:{digest[:12]}",
                outcome="allowed",
            )
            record.status = "released"
            record.released_at_utc = now
            record.audit_hash = event.integrity_hash
            self._persist_record(record)
            return record

    def reset_for_tests(self) -> None:
        with self._lock:
            self._records.clear()
        get_db().clear_namespace("trustee_vault_records")


_quorum_manager = TrusteeQuorumManager()


def get_trustee_quorum_manager() -> TrusteeQuorumManager:
    return _quorum_manager
