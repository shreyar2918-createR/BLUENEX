"""SQLite WAL persistence with versioned schema migrations and AES-256-GCM encryption at rest."""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import Settings, get_settings

CURRENT_SCHEMA_VERSION = 1
logger = logging.getLogger("ghost_paper.database")
_SAFE_DOC_ID_RE = re.compile(r"[^A-Za-z0-9_.-]+")


def _firestore_doc_id(namespace: str, key: str) -> str:
    safe_key = _SAFE_DOC_ID_RE.sub("_", key)[:120]
    digest = hashlib.sha1(f"{namespace}:{key}".encode("utf-8")).hexdigest()[:12]
    return f"{namespace}__{safe_key}__{digest}"


class DatabasePersistence:
    """Thread-safe SQLite backing store preserving application state across restarts."""

    def __init__(self) -> None:
        # Re-entrant lock prevents deadlock when _ensure_conn() triggers configure()
        self._lock = RLock()
        self._db_path: str = ""
        self._persistence_backend: str = "sqlite"
        self._conn: sqlite3.Connection | None = None
        self._at_rest_key: bytes = b""

    def _firestore_client_if_active(self) -> Any | None:
        if self._persistence_backend not in ("hybrid", "firestore"):
            return None
        try:
            from app.core.firebase_client import get_firestore_client

            return get_firestore_client()
        except Exception:
            return None

    @property
    def db_path(self) -> str:
        return self._db_path

    def _derive_at_rest_key(self, settings: Settings, db_file: Path | None) -> bytes:
        raw_secret = (settings.master_kek_secret or "").strip() or (settings.session_secret or "").strip()
        if raw_secret:
            return hashlib.sha256(f"ghost-paper:at-rest:{raw_secret}".encode("utf-8")).digest()
        if settings.is_production:
            raise RuntimeError("MASTER_KEK_SECRET or SESSION_SECRET must be set in production.")
        if db_file is not None:
            dev_key_file = db_file.parent / ".local_dev_kek"
            if dev_key_file.is_file():
                data = dev_key_file.read_bytes()
                if len(data) == 32:
                    return data
            dev_key = secrets.token_bytes(32)
            dev_key_file.parent.mkdir(parents=True, exist_ok=True)
            dev_key_file.write_bytes(dev_key)
            return dev_key
        return secrets.token_bytes(32)

    def configure(self, settings: Settings | None = None) -> None:
        cfg = settings or get_settings()
        target = cfg.database_path.strip() or "./data/ghost_paper.db"
        with self._lock:
            self._persistence_backend = cfg.persistence_backend
            if self._conn is not None:
                self._conn.close()
                self._conn = None

            self._db_path = target
            if target == ":memory:":
                db_file: Path | None = None
                self._conn = sqlite3.connect(":memory:", check_same_thread=False)
            else:
                db_file = Path(target)
                if not db_file.is_absolute():
                    backend_root = Path(__file__).resolve().parents[2]
                    db_file = backend_root / db_file
                db_file.parent.mkdir(parents=True, exist_ok=True)
                self._db_path = str(db_file)
                self._conn = sqlite3.connect(str(db_file), check_same_thread=False)
                self._conn.execute("PRAGMA journal_mode=WAL;")

            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._at_rest_key = self._derive_at_rest_key(cfg, db_file)
            self._migrate_unlocked()

    def _ensure_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            self.configure(get_settings())
        assert self._conn is not None
        return self._conn

    def _migrate_unlocked(self) -> None:
        assert self._conn is not None
        cur = self._conn.cursor()
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at_utc TEXT NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS kv_state (
                namespace TEXT NOT NULL,
                item_key TEXT NOT NULL,
                encrypted INTEGER NOT NULL DEFAULT 0,
                nonce_b64 TEXT,
                payload TEXT NOT NULL,
                updated_at_utc TEXT NOT NULL,
                PRIMARY KEY (namespace, item_key)
            )
            """
        )
        row = cur.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
        current_ver = row[0] if row and row[0] is not None else 0
        if current_ver < CURRENT_SCHEMA_VERSION:
            cur.execute(
                "INSERT OR REPLACE INTO schema_migrations (version, applied_at_utc) VALUES (?, ?)",
                (CURRENT_SCHEMA_VERSION, datetime.now(timezone.utc).isoformat()),
            )
        self._conn.commit()

    def get_schema_version(self) -> int:
        with self._lock:
            conn = self._ensure_conn()
            row = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()
            return int(row[0]) if row and row[0] is not None else 0

    def save_item(
        self,
        namespace: str,
        key: str,
        value: Any,
        *,
        encrypt_at_rest: bool = False,
    ) -> None:
        raw_json = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock:
            conn = self._ensure_conn()
            if encrypt_at_rest:
                nonce = os.urandom(12)
                aad = f"gp:kv:{namespace}:{key}".encode("utf-8")
                ct = AESGCM(self._at_rest_key).encrypt(nonce, raw_json, aad)
                nonce_b64: str | None = base64.b64encode(nonce).decode("ascii")
                payload_text = base64.b64encode(ct).decode("ascii")
                enc_flag = 1
            else:
                nonce_b64 = None
                payload_text = raw_json.decode("utf-8")
                enc_flag = 0

            conn.execute(
                """
                INSERT INTO kv_state (namespace, item_key, encrypted, nonce_b64, payload, updated_at_utc)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(namespace, item_key) DO UPDATE SET
                    encrypted=excluded.encrypted,
                    nonce_b64=excluded.nonce_b64,
                    payload=excluded.payload,
                    updated_at_utc=excluded.updated_at_utc
                """,
                (namespace, key, enc_flag, nonce_b64, payload_text, now_iso),
            )
            conn.commit()

        fs_client = self._firestore_client_if_active()
        if fs_client is not None:
            self._save_to_firestore(
                fs_client=fs_client,
                namespace=namespace,
                key=key,
                value=value,
                enc_flag=enc_flag,
                nonce_b64=nonce_b64,
                payload_text=payload_text,
                updated_at_utc=now_iso,
            )

    @staticmethod
    def _save_to_firestore(
        *,
        fs_client: Any,
        namespace: str,
        key: str,
        value: Any,
        enc_flag: int,
        nonce_b64: str | None,
        payload_text: str,
        updated_at_utc: str,
    ) -> None:
        doc_id = _firestore_doc_id(namespace, key)
        fs_client.collection("gp_kv_state").document(doc_id).set(
            {
                "namespace": namespace,
                "item_key": key,
                "encrypted": enc_flag,
                "nonce_b64": nonce_b64,
                "payload": payload_text,
                "updated_at_utc": updated_at_utc,
            }
        )
        # Mirror non-confidential queryable metadata collections matching firestore.indexes.json
        if enc_flag == 0 and isinstance(value, dict):
            if namespace in ("auth_audit", "security_audit"):
                fs_client.collection("audit_logs").document(key).set(value)
            elif namespace == "exam_schedules":
                fs_client.collection("exams").document(key).set(value)
            elif namespace == "trustee_approvals":
                fs_client.collection("trustee_approvals").document(key).set(
                    {
                        "paper_id": value.get("paper_id"),
                        "exam_id": value.get("exam_id"),
                        "status": value.get("status"),
                        "required_approvals": value.get("required_approvals"),
                        "total_trustees": value.get("total_trustees"),
                        "submitted_at_utc": updated_at_utc,
                    }
                )

    def load_namespace(self, namespace: str) -> list[tuple[str, Any]]:
        if self._persistence_backend == "firestore":
            fs_client = self._firestore_client_if_active()
            if fs_client is not None:
                docs = fs_client.collection("gp_kv_state").where("namespace", "==", namespace).stream()
                rows: list[tuple[str, int, str | None, str]] = []
                for doc in docs:
                    d = doc.to_dict() or {}
                    rows.append(
                        (
                            str(d["item_key"]),
                            int(d.get("encrypted", 0)),
                            d.get("nonce_b64"),
                            str(d["payload"]),
                        )
                    )
                with self._lock:
                    key_bytes = self._at_rest_key
                return self._decode_rows(namespace, rows, key_bytes)

        with self._lock:
            conn = self._ensure_conn()
            rows = conn.execute(
                "SELECT item_key, encrypted, nonce_b64, payload FROM kv_state WHERE namespace = ? ORDER BY rowid ASC",
                (namespace,),
            ).fetchall()
            key_bytes = self._at_rest_key
        return self._decode_rows(namespace, rows, key_bytes)

    @staticmethod
    def _decode_rows(
        namespace: str,
        rows: list[tuple[str, int, str | None, str]],
        key_bytes: bytes,
    ) -> list[tuple[str, Any]]:
        out: list[tuple[str, Any]] = []
        for item_key, enc_flag, nonce_b64, payload_text in rows:
            if enc_flag:
                nonce = base64.b64decode(nonce_b64, validate=True)
                ct = base64.b64decode(payload_text, validate=True)
                aad = f"gp:kv:{namespace}:{item_key}".encode("utf-8")
                plain = AESGCM(key_bytes).decrypt(nonce, ct, aad).decode("utf-8")
                out.append((item_key, json.loads(plain)))
            else:
                out.append((item_key, json.loads(payload_text)))
        return out

    def delete_item(self, namespace: str, key: str) -> None:
        with self._lock:
            conn = self._ensure_conn()
            conn.execute(
                "DELETE FROM kv_state WHERE namespace = ? AND item_key = ?",
                (namespace, key),
            )
            conn.commit()
        fs_client = self._firestore_client_if_active()
        if fs_client is not None:
            fs_client.collection("gp_kv_state").document(_firestore_doc_id(namespace, key)).delete()

    def clear_namespace(self, namespace: str) -> None:
        with self._lock:
            conn = self._ensure_conn()
            conn.execute("DELETE FROM kv_state WHERE namespace = ?", (namespace,))
            conn.commit()
        fs_client = self._firestore_client_if_active()
        if fs_client is not None:
            for doc in fs_client.collection("gp_kv_state").where("namespace", "==", namespace).stream():
                doc.reference.delete()

    def clear_all(self) -> None:
        with self._lock:
            conn = self._ensure_conn()
            conn.execute("DELETE FROM kv_state")
            conn.commit()

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None


_db = DatabasePersistence()


def get_db() -> DatabasePersistence:
    return _db
