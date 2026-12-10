"""Secure Exam Paper Distribution Pipeline: Real/Decoy bundling, Shamir SSS, Dual-Admin Sync & Time-Lock."""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

from .crypto_utils import (
    b64url_decode,
    b64url_encode,
    build_package_aad,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_aes256_key,
)
from .shamir import combine_aes256_shares, split_aes256_key
from .watermark import watermark_text


@dataclass
class DistributionSession:
    """In-memory state for a single encrypted real+decoy distribution bundle."""

    bundle_id: str
    exam_id: str
    subject: str
    allowed_centres: list[str]
    nonce_b64: str
    ciphertext_b64: str
    decoy_count: int
    threshold: int
    num_shares: int
    # Simulated isolated key-share servers: {server_name: {"index": int, "share_b64": str}}
    share_servers: dict[str, dict[str, str | int]]
    delay_seconds: int = 40
    window_seconds: int = 60
    approvals: dict[str, float] = field(default_factory=dict)
    release_at: Optional[float] = None
    created_at: float = field(default_factory=time.time)


class SecureDistributionPipeline:
    """Manages real+decoy obfuscated ingest, 2-of-3 Shamir key splitting, dual-admin sync, and time-lock."""

    def __init__(self) -> None:
        self._session: Optional[DistributionSession] = None

    @property
    def has_active_bundle(self) -> bool:
        return self._session is not None

    def ingest_and_encrypt(
        self,
        exam_id: str,
        subject: str,
        real_paper_text: str,
        decoy_papers: list[str],
        allowed_centres: list[str] | None = None,
        delay_seconds: int = 40,
        window_seconds: int = 60,
        threshold: int = 2,
        num_shares: int = 3,
    ) -> dict:
        """Bundle real + decoy papers, AES-256-GCM encrypt, and split key via Shamir SSS."""
        if not real_paper_text.strip():
            raise ValueError("Real paper text must not be empty.")
        if not decoy_papers:
            raise ValueError("At least one decoy paper is required for obfuscation.")

        centres = allowed_centres or ["CENTRE-01", "CENTRE-02"]
        bundle_id = f"BND-{uuid.uuid4().hex[:10].upper()}"
        aes_key_b64 = generate_aes256_key()

        payload = json.dumps(
            {
                "exam_id": exam_id,
                "subject": subject,
                "real": real_paper_text,
                "decoys": decoy_papers,
            },
            ensure_ascii=False,
        ).encode("utf-8")

        aad = build_package_aad("1.0", bundle_id, exam_id, ",".join(centres))
        nonce_b64, ciphertext_b64 = encrypt_aes_gcm(aes_key_b64, payload, aad)

        shares = split_aes256_key(aes_key_b64, threshold=threshold, num_shares=num_shares)
        share_servers = {
            f"server_{s['index']}": s for s in shares
        }

        self._session = DistributionSession(
            bundle_id=bundle_id,
            exam_id=exam_id,
            subject=subject,
            allowed_centres=centres,
            nonce_b64=nonce_b64,
            ciphertext_b64=ciphertext_b64,
            decoy_count=len(decoy_papers),
            threshold=threshold,
            num_shares=num_shares,
            share_servers=share_servers,
            delay_seconds=delay_seconds,
            window_seconds=window_seconds,
        )
        return self.get_status()

    def approve(self, actor: str, now: Optional[float] = None) -> dict:
        """Record a synchronized approval from 'sender' or an allowed centre_id."""
        if self._session is None:
            raise ValueError("No distribution bundle has been ingested yet.")
        s = self._session
        if actor != "sender" and actor not in s.allowed_centres:
            raise ValueError(f"Unknown actor '{actor}'. Must be 'sender' or one of {s.allowed_centres}.")

        ts = now if now is not None else time.time()
        if s.release_at is None:
            s.approvals[actor] = ts
            recent = {u for u, t in s.approvals.items() if ts - t <= s.window_seconds}
            if "sender" in recent and (recent & set(s.allowed_centres)):
                s.release_at = ts + s.delay_seconds
        return self.get_status(now=ts)

    def cancel(self, now: Optional[float] = None) -> dict:
        """Cancel an active countdown before release_at."""
        if self._session is None:
            raise ValueError("No distribution bundle has been ingested yet.")
        s = self._session
        ts = now if now is not None else time.time()
        if s.release_at is not None and ts < s.release_at:
            s.approvals.clear()
            s.release_at = None
        return self.get_status(now=ts)

    def get_status(self, now: Optional[float] = None) -> dict:
        """Return current lock, approval, share-server, and countdown status."""
        if self._session is None:
            return {"active": False, "state": "EMPTY"}

        s = self._session
        ts = now if now is not None else time.time()
        recent_approvals = sorted(
            u for u, t in s.approvals.items() if ts - t <= s.window_seconds
        )
        if s.release_at is None:
            state = "LOCKED"
            seconds_remaining = None
        elif ts < s.release_at:
            state = "COUNTDOWN"
            seconds_remaining = max(1, int(s.release_at - ts) + 1)
        else:
            state = "UNLOCKED"
            seconds_remaining = 0

        return {
            "active": True,
            "state": state,
            "bundle_id": s.bundle_id,
            "exam_id": s.exam_id,
            "subject": s.subject,
            "allowed_centres": s.allowed_centres,
            "decoy_count": s.decoy_count,
            "threshold": s.threshold,
            "num_shares": s.num_shares,
            "share_servers": [
                {"server": name, "index": info["index"], "share_preview": str(info["share_b64"])[:12] + "..."}
                for name, info in s.share_servers.items()
            ],
            "delay_seconds": s.delay_seconds,
            "window_seconds": s.window_seconds,
            "recent_approvals": recent_approvals,
            "seconds_remaining": seconds_remaining,
        }

    def unlock_for_centre(self, centre_id: str, now: Optional[float] = None) -> dict:
        """Reconstruct key from Shamir shares, decrypt bundle, and return watermarked real paper."""
        if self._session is None:
            raise ValueError("No distribution bundle has been ingested yet.")
        s = self._session
        if centre_id not in s.allowed_centres:
            raise ValueError(f"Centre '{centre_id}' is not authorized for this bundle.")

        ts = now if now is not None else time.time()
        if s.release_at is None or ts < s.release_at:
            remaining = int(s.release_at - ts) + 1 if s.release_at else None
            raise PermissionError(
                f"Bundle is still time-locked (remaining={remaining}s)."
            )

        # Fetch k shares from isolated share servers and reconstruct AES-256 key in memory
        selected = list(s.share_servers.values())[: s.threshold]
        key_b64 = combine_aes256_shares([(int(item["index"]), str(item["share_b64"])) for item in selected])

        aad = build_package_aad("1.0", s.bundle_id, s.exam_id, ",".join(s.allowed_centres))
        plaintext = decrypt_aes_gcm(key_b64, s.nonce_b64, s.ciphertext_b64, aad)
        bundle_data = json.loads(plaintext.decode("utf-8"))

        watermarked_real = watermark_text(bundle_data["real"], centre_id)
        return {
            "bundle_id": s.bundle_id,
            "exam_id": s.exam_id,
            "subject": s.subject,
            "centre_id": centre_id,
            "watermarked_paper": watermarked_real,
            "decoy_count_stripped": len(bundle_data.get("decoys", [])),
        }
