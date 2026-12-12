"""Member 3 3-stage AES-256-GCM split storage, decoy mixing, combine, and signature verification."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import secrets
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Any

from pypdf import PdfReader, PdfWriter

from app.core.database import get_db
from app.core.roles import UserRole
from app.modules.paper_engine.repository import get_paper_repository
from app.modules.security.aes_gcm import (
    decrypt_aes_gcm,
    derive_session_crypto_material,
    encrypt_aes_gcm,
    sign_authentic_shard,
    verify_authentic_shard,
)
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.dual_boss_firewall import get_dual_boss_firewall


@dataclass
class StoredShard:
    shard_id: str
    node_id: str
    nonce_b64: str
    ciphertext_b64: str
    aad: str


def _split_pdf_bytes_to_pages(pdf_bytes: bytes) -> list[bytes]:
    """Split a PDF byte stream into single-page PDF byte buffers."""
    try:
        reader = PdfReader(io.BytesIO(pdf_bytes))
    except Exception as exc:
        raise ValueError(f"Invalid PDF payload: {exc}") from exc
    if not reader.pages:
        raise ValueError("Uploaded PDF contains 0 pages.")
    page_buffers: list[bytes] = []
    for page in reader.pages:
        writer = PdfWriter()
        writer.add_page(page)
        out = io.BytesIO()
        writer.write(out)
        page_buffers.append(out.getvalue())
    return page_buffers


def _build_decoy_pdf_bytes(page_bytes: bytes, decoy_idx: int, page_idx: int) -> bytes:
    """Create a mutated PDF page decoy so ciphertext and metadata cannot pass verification."""
    writer = PdfWriter()
    reader = PdfReader(io.BytesIO(page_bytes))
    writer.add_page(reader.pages[0])
    writer.add_metadata(
        {
            "/Title": f"VARIANT-{decoy_idx + 1}-PAGE-{page_idx + 1}",
            "/Subject": f"REF-{secrets.token_hex(4)}",
        }
    )
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def _assemble_pdf_pages(page_buffers: list[bytes]) -> bytes:
    """Reassemble verified single-page PDF buffers in exact page order."""
    merged = PdfWriter()
    for buf in page_buffers:
        reader = PdfReader(io.BytesIO(buf))
        for page in reader.pages:
            merged.add_page(page)
    out = io.BytesIO()
    merged.write(out)
    return out.getvalue()


class SplitStorageEngine:
    """Stores authentic + decoy encrypted page shards across 4 isolated logical storage nodes."""

    NODES = ("node_1", "node_2", "node_3", "node_4")

    def __init__(self) -> None:
        self._lock = Lock()
        self._node_shards: dict[str, list[StoredShard]] = defaultdict(list)

    def _encrypt_and_pack_shard(
        self,
        *,
        paper_id: str,
        title: str,
        fmt: str,
        page_idx: int,
        total_pages: int,
        content_bytes: bytes,
        signature: dict[str, Any],
        material: Any,
        node_index: int,
    ) -> StoredShard:
        shard_id = f"sh_{secrets.token_hex(8)}"
        payload = {
            "paperId": paper_id,
            "title": title,
            "format": fmt,
            "pageIndex": page_idx,
            "totalPages": total_pages,
            "contentBase64": base64.b64encode(content_bytes).decode("ascii"),
            "signature": signature,
        }
        aad = f"{paper_id}|{shard_id}|v1"
        nonce_b64, ct_b64 = encrypt_aes_gcm(
            material.encryption_key,
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8"),
            aad.encode("utf-8"),
        )
        return StoredShard(
            shard_id=shard_id,
            node_id=self.NODES[node_index % len(self.NODES)],
            nonce_b64=nonce_b64,
            ciphertext_b64=ct_b64,
            aad=aad,
        )

    def split_and_distribute(
        self,
        *,
        firewall_session_id: str,
        paper_id: str,
        pages: list[str] | None,
        pdf_base64: str | None = None,
        title: str | None,
        decoy_count: int,
        actor_uid: str,
        actor_role: UserRole,
    ) -> dict[str, Any]:
        session = get_dual_boss_firewall().get_active_session(firewall_session_id)
        resolved_title = title or "Confidential Question Paper"
        resolved_format = "json"
        real_page_bytes: list[bytes] = []

        if pdf_base64 and pdf_base64.strip():
            try:
                raw_pdf = base64.b64decode(pdf_base64.strip(), validate=True)
            except Exception as exc:
                raise ValueError("pdf_base64 must be valid base64-encoded PDF bytes.") from exc
            real_page_bytes = _split_pdf_bytes_to_pages(raw_pdf)
            resolved_format = "pdf"
        else:
            resolved_pages = list(pages) if pages else []
            # If pages omitted, resolve student-safe questions ONLY (never confidential answer keys)
            if not resolved_pages:
                repo = get_paper_repository()
                stored = repo.get_generated_paper(paper_id)
                if stored is not None:
                    resolved_pages = [
                        f"Q{q.question_number} ({q.topic}): {q.question} | "
                        f"A) {q.option_A} B) {q.option_B} C) {q.option_C} D) {q.option_D}"
                        for q in stored.questions
                    ]
                else:
                    loaded = repo.get_archive_set(paper_id)
                    if loaded is not None:
                        resolved_pages = [
                            f"Q{q.question_number} ({q.topic}): {q.question} | "
                            f"A) {q.option_A} B) {q.option_B} C) {q.option_C} D) {q.option_D}"
                            for q in loaded.questions
                        ]
            if not resolved_pages:
                raise ValueError("Provide non-empty pages, pdf_base64, or an existing paper_id/set_id to split.")
            real_page_bytes = [p.encode("utf-8") for p in resolved_pages]

        material = derive_session_crypto_material(bytes(session.master_key), paper_id)
        total_pages = len(real_page_bytes)
        prepared_shards: list[StoredShard] = []

        # 1. Authentic shards (valid SHA-256 + HMAC-SHA256 watermark + Ed25519 signature)
        for idx, content_bytes in enumerate(real_page_bytes):
            sig = sign_authentic_shard(
                paper_id=paper_id,
                page_index=idx,
                total_pages=total_pages,
                content_bytes=content_bytes,
                material=material,
                fmt=resolved_format,
            )
            prepared_shards.append(
                self._encrypt_and_pack_shard(
                    paper_id=paper_id,
                    title=resolved_title,
                    fmt=resolved_format,
                    page_idx=idx,
                    total_pages=total_pages,
                    content_bytes=content_bytes,
                    signature=sig,
                    material=material,
                    node_index=len(prepared_shards),
                )
            )

        # 2. Encrypted decoy shards (indistinguishable AES-GCM ciphertext, invalid signatures)
        for d in range(decoy_count):
            for idx, real_bytes in enumerate(real_page_bytes):
                if resolved_format == "pdf":
                    decoy_bytes = _build_decoy_pdf_bytes(real_bytes, d, idx)
                else:
                    page_text = real_bytes.decode("utf-8")
                    decoy_bytes = f"[DECOY SET {d + 1} PAGE {idx + 1}] {page_text[::-1][:80]}".encode("utf-8")
                fake_sig = {
                    "contentSha256": hashlib.sha256(decoy_bytes).hexdigest(),
                    "watermarkHmac": os.urandom(32).hex(),
                    "ed25519Signature": base64.b64encode(os.urandom(64)).decode("ascii"),
                }
                prepared_shards.append(
                    self._encrypt_and_pack_shard(
                        paper_id=paper_id,
                        title=resolved_title,
                        fmt=resolved_format,
                        page_idx=idx,
                        total_pages=total_pages,
                        content_bytes=decoy_bytes,
                        signature=fake_sig,
                        material=material,
                        node_index=len(prepared_shards),
                    )
                )

        dist: dict[str, int] = {n: 0 for n in self.NODES}
        with self._lock:
            self._node_shards[paper_id] = prepared_shards
        get_db().save_item(
            "split_shards",
            paper_id,
            [
                {
                    "shard_id": s.shard_id,
                    "node_id": s.node_id,
                    "nonce_b64": s.nonce_b64,
                    "ciphertext_b64": s.ciphertext_b64,
                    "aad": s.aad,
                }
                for s in prepared_shards
            ],
            encrypt_at_rest=True,
        )
        for s in prepared_shards:
            dist[s.node_id] += 1

        get_security_audit_logger().log_event(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="PAPER_SPLIT_DISTRIBUTED",
            resource_id=paper_id,
            outcome=f"allowed:real={total_pages}:decoys={decoy_count}",
        )

        return {
            "status": "SPLIT_AND_DISTRIBUTED",
            "paper_id": paper_id,
            "real_pages_count": total_pages,
            "decoy_papers_count": decoy_count,
            "total_shards_stored": len(prepared_shards),
            "node_distribution": dist,
        }

    def tamper_shard_for_tests(self, paper_id: str, shard_index: int = 0) -> None:
        """Corrupt ciphertext of a stored shard to verify AEAD tamper rejection."""
        with self._lock:
            shards = self._node_shards.get(paper_id)
            if not shards or shard_index >= len(shards):
                raise KeyError("Target shard missing")
            s = shards[shard_index]
            raw = bytearray(base64.b64decode(s.ciphertext_b64))
            raw[0] ^= 0xFF
            s.ciphertext_b64 = base64.b64encode(bytes(raw)).decode("ascii")

    def combine_shards(
        self,
        *,
        firewall_session_id: str,
        paper_id: str,
        actor_uid: str,
        actor_role: UserRole,
    ) -> dict[str, Any]:
        session = get_dual_boss_firewall().get_active_session(firewall_session_id)
        with self._lock:
            shards = list(self._node_shards.get(paper_id, []))
        if not shards:
            raise KeyError(f"No shards found across storage nodes for paper '{paper_id}'.")

        material = derive_session_crypto_material(bytes(session.master_key), paper_id)
        decrypted: list[dict[str, Any]] = []
        failures: list[dict[str, str]] = []

        for shard in shards:
            try:
                raw = decrypt_aes_gcm(
                    material.encryption_key,
                    shard.nonce_b64,
                    shard.ciphertext_b64,
                    shard.aad.encode("utf-8"),
                )
                decrypted.append(
                    {
                        "shardId": shard.shard_id,
                        "sourceServer": shard.node_id,
                        "payload": json.loads(raw.decode("utf-8")),
                    }
                )
            except Exception as exc:
                failures.append(
                    {"shardId": shard.shard_id, "sourceServer": shard.node_id, "reason": str(exc)}
                )

        bundle_id = f"bnd_{secrets.token_hex(10)}"
        session.combined_bundles[bundle_id] = {
            "paper_id": paper_id,
            "created_at_utc": datetime.now(timezone.utc),
            "decrypted_shards": decrypted,
            "decryption_failures": failures,
        }

        get_security_audit_logger().log_event(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="PAPER_COMBINED_UNVERIFIED",
            resource_id=f"{paper_id}:{bundle_id}",
            outcome=f"allowed:decrypted={len(decrypted)}:failures={len(failures)}",
        )

        return {
            "status": "COMBINED_UNVERIFIED",
            "bundle_id": bundle_id,
            "paper_id": paper_id,
            "nodes_queried": len(self.NODES),
            "total_shards_fetched": len(shards),
            "decrypted_count": len(decrypted),
            "decryption_failures_count": len(failures),
        }

    def verify_and_filter_bundle(
        self,
        *,
        firewall_session_id: str,
        bundle_id: str,
        actor_uid: str,
        actor_role: UserRole,
    ) -> dict[str, Any]:
        session = get_dual_boss_firewall().get_active_session(firewall_session_id)
        bundle = session.combined_bundles.pop(bundle_id, None)
        if bundle is None:
            raise KeyError("Combined bundle not found in active firewall session.")

        paper_id: str = bundle["paper_id"]
        material = derive_session_crypto_material(bytes(session.master_key), paper_id)

        authentic_by_idx: dict[int, tuple[str, str, bytes]] = {}
        rejected_shards: list[dict[str, object]] = []
        title = "Untitled Question Paper"
        resolved_format = "json"
        expected_total_pages: int | None = None

        for failure in bundle["decryption_failures"]:
            rejected_shards.append(
                {
                    "shardId": failure["shardId"],
                    "sourceServer": failure["sourceServer"],
                    "pageIndex": None,
                    "reason": "AEAD_DECRYPTION_OR_TAMPER_FAILED",
                }
            )

        for item in bundle["decrypted_shards"]:
            payload = item["payload"]
            ok, reason = verify_authentic_shard(payload, material)
            if not ok:
                rejected_shards.append(
                    {
                        "shardId": item["shardId"],
                        "sourceServer": item["sourceServer"],
                        "pageIndex": payload.get("pageIndex"),
                        "reason": reason,
                    }
                )
                continue

            idx = int(payload["pageIndex"])
            if idx in authentic_by_idx:
                rejected_shards.append(
                    {
                        "shardId": item["shardId"],
                        "sourceServer": item["sourceServer"],
                        "pageIndex": idx,
                        "reason": "DUPLICATE_AUTHENTIC_PAGE_INDEX",
                    }
                )
                continue

            title = str(payload.get("title") or title)
            resolved_format = str(payload.get("format") or "json")
            expected_total_pages = int(payload["totalPages"])
            page_bytes = base64.b64decode(payload["contentBase64"])
            authentic_by_idx[idx] = (item["shardId"], item["sourceServer"], page_bytes)

        if not authentic_by_idx or expected_total_pages is None:
            raise ValueError("Verification failed: no authentic pages passed cryptographic checks.")

        ordered_pages: list[str] = []
        ordered_pdf_bytes: list[bytes] = []
        provenance: list[dict[str, object]] = []
        for idx in range(expected_total_pages):
            if idx not in authentic_by_idx:
                raise ValueError(f"Paper incomplete after filtering: missing verified page index {idx}.")
            sid, src, raw_bytes = authentic_by_idx[idx]
            if resolved_format == "pdf":
                ordered_pdf_bytes.append(raw_bytes)
                reader = PdfReader(io.BytesIO(raw_bytes))
                extracted = (reader.pages[0].extract_text() or "").strip() if reader.pages else ""
                ordered_pages.append(extracted or f"[Verified PDF Page {idx + 1}]")
            else:
                ordered_pages.append(raw_bytes.decode("utf-8"))
            provenance.append({"pageIndex": idx, "shardId": sid, "sourceServer": src})

        reassembled_pdf_b64: str | None = None
        if resolved_format == "pdf":
            reassembled_pdf_b64 = base64.b64encode(_assemble_pdf_pages(ordered_pdf_bytes)).decode("ascii")

        get_security_audit_logger().log_event(
            actor_uid=actor_uid,
            actor_role=actor_role,
            action="PAPER_VERIFIED_AND_FILTERED",
            resource_id=paper_id,
            outcome=f"allowed:verified={len(ordered_pages)}:rejected={len(rejected_shards)}",
        )

        return {
            "status": "VERIFIED_AUTHENTIC",
            "paper_id": paper_id,
            "title": title,
            "format": resolved_format,
            "total_pages": expected_total_pages,
            "verified_pages_count": len(ordered_pages),
            "filtered_decoys_count": len(rejected_shards),
            "rejected_shards": rejected_shards,
            "page_provenance": provenance,
            "pages": ordered_pages,
            "pdf_base64": reassembled_pdf_b64,
            "answer_key_included": False,
        }

    def reload_from_db(self) -> None:
        rows = get_db().load_namespace("split_shards")
        with self._lock:
            self._node_shards.clear()
            for pid, items in rows:
                self._node_shards[pid] = [
                    StoredShard(
                        shard_id=d["shard_id"],
                        node_id=d["node_id"],
                        nonce_b64=d["nonce_b64"],
                        ciphertext_b64=d["ciphertext_b64"],
                        aad=d["aad"],
                    )
                    for d in items
                ]

    def reset_for_tests(self) -> None:
        with self._lock:
            self._node_shards.clear()
        get_db().clear_namespace("split_shards")


_split_storage = SplitStorageEngine()


def get_split_storage_engine() -> SplitStorageEngine:
    return _split_storage
