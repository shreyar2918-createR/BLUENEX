"""Examination schedule, lifecycle state machine, and centre-assignment store."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from threading import Lock
from typing import Literal

from app.core.database import get_db
from app.core.roles import UserRole
from app.modules.security.audit_logger import get_security_audit_logger

ExamStatus = Literal["scheduled", "ready", "active", "completed", "cancelled"]


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


@dataclass
class ExamLifecycleRecord:
    exam_id: str
    title: str
    subject_code: str
    scheduled_start_utc: datetime
    scheduled_end_utc: datetime
    required_trustee_quorum: int
    status: ExamStatus = "scheduled"
    paper_id: str | None = None
    assigned_centre_ids: list[str] = field(default_factory=list)
    release_delay_seconds: int = 0
    release_unlocked_at_utc: datetime | None = None


class ExamLifecycleStore:
    """Thread-safe in-memory examination schedule & assignment registry."""

    _TERMINAL_STATES: frozenset[ExamStatus] = frozenset({"completed", "cancelled"})

    def __init__(self) -> None:
        self._lock = Lock()
        self._exams: dict[str, ExamLifecycleRecord] = {}

    def create_exam(
        self,
        *,
        exam_id: str,
        title: str,
        subject_code: str,
        scheduled_start_utc: datetime,
        scheduled_end_utc: datetime,
        required_trustee_quorum: int,
        paper_id: str | None = None,
        assigned_centre_ids: list[str] | None = None,
        release_delay_seconds: int = 0,
        actor_uid: str,
        actor_role: UserRole,
    ) -> ExamLifecycleRecord:
        start = _ensure_utc(scheduled_start_utc)
        end = _ensure_utc(scheduled_end_utc)
        if end <= start:
            raise ValueError("scheduled_end_utc must be strictly after scheduled_start_utc.")
        if release_delay_seconds < 0:
            raise ValueError("release_delay_seconds must be non-negative.")

        cleaned_centres = list(dict.fromkeys(c.strip() for c in (assigned_centre_ids or []) if c.strip()))
        cleaned_paper_id = paper_id.strip() if paper_id and paper_id.strip() else None

        with self._lock:
            if exam_id in self._exams:
                raise KeyError(f"Exam '{exam_id}' already exists.")
            record = ExamLifecycleRecord(
                exam_id=exam_id.strip(),
                title=title.strip(),
                subject_code=subject_code.strip(),
                scheduled_start_utc=start,
                scheduled_end_utc=end,
                required_trustee_quorum=required_trustee_quorum,
                status="scheduled",
                paper_id=cleaned_paper_id,
                assigned_centre_ids=cleaned_centres,
                release_delay_seconds=int(release_delay_seconds),
            )
            self._exams[record.exam_id] = record
        self._persist_exam(record)

        get_security_audit_logger().log_event(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="EXAM_SCHEDULED",
            resource_id=record.exam_id,
            outcome=f"allowed:centres={len(cleaned_centres)}",
        )
        return record

    def update_status(
        self,
        *,
        exam_id: str,
        new_status: ExamStatus,
        actor_uid: str,
        actor_role: UserRole,
    ) -> ExamLifecycleRecord:
        with self._lock:
            record = self._exams.get(exam_id)
            if record is None:
                raise KeyError(f"Exam '{exam_id}' not found.")
            if record.status in self._TERMINAL_STATES and new_status != record.status:
                raise ValueError(
                    f"Exam '{exam_id}' is in terminal state '{record.status}' and cannot transition to '{new_status}'."
                )
            record.status = new_status
            if new_status in ("ready", "active") and record.release_delay_seconds > 0 and record.release_unlocked_at_utc is None:
                record.release_unlocked_at_utc = datetime.now(timezone.utc) + timedelta(
                    seconds=record.release_delay_seconds
                )
        self._persist_exam(record)

        get_security_audit_logger().log_event(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="EXAM_STATUS_UPDATED",
            resource_id=exam_id,
            outcome=f"status:{new_status}",
        )
        return record

    def assign_centres_and_paper(
        self,
        *,
        exam_id: str,
        paper_id: str,
        centre_ids: list[str],
        actor_uid: str,
        actor_role: UserRole,
    ) -> ExamLifecycleRecord:
        cleaned_centres = list(dict.fromkeys(c.strip() for c in centre_ids if c.strip()))
        with self._lock:
            record = self._exams.get(exam_id)
            if record is None:
                raise KeyError(f"Exam '{exam_id}' not found.")
            if record.status in self._TERMINAL_STATES:
                raise ValueError(f"Cannot modify assignments for '{record.status}' exam '{exam_id}'.")
            record.paper_id = paper_id.strip()
            record.assigned_centre_ids = cleaned_centres
        self._persist_exam(record)

        get_security_audit_logger().log_event(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="EXAM_CENTRES_ASSIGNED",
            resource_id=f"{exam_id}:{paper_id}",
            outcome=f"allowed:centres={len(cleaned_centres)}",
        )
        return record

    def get_exam(self, exam_id: str) -> ExamLifecycleRecord | None:
        with self._lock:
            return self._exams.get(exam_id)

    def find_exam_for_paper(self, paper_id: str) -> ExamLifecycleRecord | None:
        with self._lock:
            for rec in self._exams.values():
                if rec.paper_id == paper_id:
                    return rec
            return None

    def list_exams(self) -> list[ExamLifecycleRecord]:
        with self._lock:
            return list(self._exams.values())

    def list_exams_for_centre(self, centre_id: str) -> list[ExamLifecycleRecord]:
        with self._lock:
            return [e for e in self._exams.values() if centre_id in e.assigned_centre_ids]

    def check_window_for_centre(
        self,
        exam_id: str,
        *,
        require_active_window: bool,
        now: datetime | None = None,
    ) -> tuple[bool, str, ExamLifecycleRecord | None]:
        current = _ensure_utc(now or datetime.now(timezone.utc))
        record = self.get_exam(exam_id)
        if record is None:
            return True, "No schedule restriction registered.", None

        if record.status == "cancelled":
            return False, f"Examination '{exam_id}' has been cancelled.", record
        if record.status == "completed":
            return False, f"Examination '{exam_id}' is already completed.", record

        if require_active_window:
            if record.status not in ("ready", "active"):
                return (
                    False,
                    f"Examination '{exam_id}' status is '{record.status}' (must be 'ready' or 'active').",
                    record,
                )
            if current < record.scheduled_start_utc:
                return (
                    False,
                    f"Examination '{exam_id}' availability window has not started yet.",
                    record,
                )
            if current > record.scheduled_end_utc:
                return (
                    False,
                    f"Examination '{exam_id}' availability window has expired.",
                    record,
                )
            if record.release_unlocked_at_utc is not None and current < record.release_unlocked_at_utc:
                remaining = int((record.release_unlocked_at_utc - current).total_seconds()) + 1
                return (
                    False,
                    f"Examination '{exam_id}' is in time-lock release cooldown ({remaining}s remaining).",
                    record,
                )

        return True, "Examination schedule and status verified.", record

    @staticmethod
    def _persist_exam(record: ExamLifecycleRecord) -> None:
        get_db().save_item(
            "exam_schedules",
            record.exam_id,
            {
                "exam_id": record.exam_id,
                "title": record.title,
                "subject_code": record.subject_code,
                "scheduled_start_utc": record.scheduled_start_utc.isoformat(),
                "scheduled_end_utc": record.scheduled_end_utc.isoformat(),
                "required_trustee_quorum": record.required_trustee_quorum,
                "status": record.status,
                "paper_id": record.paper_id,
                "assigned_centre_ids": record.assigned_centre_ids,
                "release_delay_seconds": record.release_delay_seconds,
                "release_unlocked_at_utc": (
                    record.release_unlocked_at_utc.isoformat()
                    if record.release_unlocked_at_utc
                    else None
                ),
            },
        )

    def reload_from_db(self) -> None:
        rows = get_db().load_namespace("exam_schedules")
        with self._lock:
            self._exams.clear()
            for eid, d in rows:
                unlocked_raw = d.get("release_unlocked_at_utc")
                self._exams[eid] = ExamLifecycleRecord(
                    exam_id=d["exam_id"],
                    title=d["title"],
                    subject_code=d["subject_code"],
                    scheduled_start_utc=datetime.fromisoformat(d["scheduled_start_utc"]),
                    scheduled_end_utc=datetime.fromisoformat(d["scheduled_end_utc"]),
                    required_trustee_quorum=int(d["required_trustee_quorum"]),
                    status=d["status"],
                    paper_id=d.get("paper_id"),
                    assigned_centre_ids=list(d.get("assigned_centre_ids", [])),
                    release_delay_seconds=int(d.get("release_delay_seconds", 0)),
                    release_unlocked_at_utc=(
                        datetime.fromisoformat(unlocked_raw) if unlocked_raw else None
                    ),
                )

    def reset_for_tests(self) -> None:
        with self._lock:
            self._exams.clear()
        get_db().clear_namespace("exam_schedules")


_exam_store = ExamLifecycleStore()


def get_exam_lifecycle_store() -> ExamLifecycleStore:
    return _exam_store
