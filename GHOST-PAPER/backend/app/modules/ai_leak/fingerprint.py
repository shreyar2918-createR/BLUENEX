"""Per-centre watermark & variant fingerprint registry for leak attribution."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock

from app.core.database import get_db
from app.core.roles import UserRole
from app.modules.security.audit_logger import get_security_audit_logger


@dataclass(frozen=True)
class RegisteredFingerprint:
    paper_id: str
    centre_id: str
    variant_hash: str
    embedding_version: str | None = None
    registered_at_utc: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class FingerprintRegistry:
    """Thread-safe store mapping variant hashes and zero-width watermarks to centres."""

    def __init__(self) -> None:
        self._lock = Lock()
        self._by_hash: dict[str, RegisteredFingerprint] = {}
        self._records: list[RegisteredFingerprint] = []
        self._scans: dict[str, dict[str, object]] = {}
        self._paper_analyses: dict[str, dict[str, object]] = {}

    def register(
        self,
        *,
        paper_id: str,
        centre_id: str,
        variant_hash: str,
        embedding_version: str | None = None,
        actor_uid: str = "system",
        actor_role: UserRole = UserRole.QUESTION_SETTER,
    ) -> RegisteredFingerprint:
        normalized_hash = variant_hash.strip().lower()
        record = RegisteredFingerprint(
            paper_id=paper_id.strip(),
            centre_id=centre_id.strip(),
            variant_hash=normalized_hash,
            embedding_version=embedding_version,
        )
        with self._lock:
            self._by_hash[normalized_hash] = record
            self._records.append(record)
        get_db().save_item(
            "leak_fingerprints",
            f"{record.paper_id}:{record.centre_id}:{normalized_hash[:16]}",
            {
                "paper_id": record.paper_id,
                "centre_id": record.centre_id,
                "variant_hash": record.variant_hash,
                "embedding_version": record.embedding_version,
                "registered_at_utc": record.registered_at_utc.isoformat(),
            },
        )

        get_security_audit_logger().log_event(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="AI_LEAK_FINGERPRINT_REGISTERED",
            resource_id=f"{paper_id}:{centre_id}",
            outcome="allowed",
        )
        return record

    def lookup_by_hash(self, variant_hash: str) -> RegisteredFingerprint | None:
        with self._lock:
            return self._by_hash.get(variant_hash.strip().lower())

    def list_for_paper(self, paper_id: str) -> list[RegisteredFingerprint]:
        with self._lock:
            return [r for r in self._records if r.paper_id == paper_id]

    def save_scan_report(self, scan_report: dict[str, object]) -> None:
        scan_id = str(scan_report["scan_id"])
        with self._lock:
            self._scans[scan_id] = scan_report
        get_db().save_item("leak_scans", scan_id, scan_report)

    def get_scan_report(self, scan_id: str) -> dict[str, object] | None:
        with self._lock:
            return self._scans.get(scan_id)

    def list_scan_reports(self) -> list[dict[str, object]]:
        with self._lock:
            return list(reversed(list(self._scans.values())))

    def save_paper_analysis(self, analysis: dict[str, object]) -> None:
        analysis_id = str(analysis["analysis_id"])
        with self._lock:
            self._paper_analyses[analysis_id] = analysis
        get_db().save_item("paper_analyses", analysis_id, analysis)

    def get_paper_analysis(self, analysis_id: str) -> dict[str, object] | None:
        with self._lock:
            return self._paper_analyses.get(analysis_id)

    def list_paper_analyses(self) -> list[dict[str, object]]:
        with self._lock:
            return list(reversed(list(self._paper_analyses.values())))

    def reload_from_db(self) -> None:
        rows = get_db().load_namespace("leak_fingerprints")
        scan_rows = get_db().load_namespace("leak_scans")
        analysis_rows = get_db().load_namespace("paper_analyses")
        with self._lock:
            self._by_hash.clear()
            self._records.clear()
            self._scans.clear()
            self._paper_analyses.clear()
            for _, d in rows:
                rec = RegisteredFingerprint(
                    paper_id=d["paper_id"],
                    centre_id=d["centre_id"],
                    variant_hash=d["variant_hash"],
                    embedding_version=d.get("embedding_version"),
                    registered_at_utc=datetime.fromisoformat(d["registered_at_utc"]),
                )
                self._by_hash[rec.variant_hash] = rec
                self._records.append(rec)
            for scan_id, scan_data in scan_rows:
                self._scans[scan_id] = scan_data
            for analysis_id, analysis_data in analysis_rows:
                self._paper_analyses[analysis_id] = analysis_data

    def reset_for_tests(self) -> None:
        with self._lock:
            self._by_hash.clear()
            self._records.clear()
            self._scans.clear()
            self._paper_analyses.clear()
        get_db().clear_namespace("leak_fingerprints")
        get_db().clear_namespace("leak_scans")
        get_db().clear_namespace("paper_analyses")


_fingerprint_registry = FingerprintRegistry()


def get_fingerprint_registry() -> FingerprintRegistry:
    return _fingerprint_registry
