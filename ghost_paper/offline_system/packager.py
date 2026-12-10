"""Packager for creating encrypted offline question-paper packages and signed tokens."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional

from .crypto_utils import (
    build_package_aad,
    canonical_json_bytes,
    compute_package_sha256,
    encrypt_aes_gcm,
    ensure_utc,
    sign_ed25519,
    utc_now,
)
from .models import (
    AuthTokenPayload,
    EncryptedPackage,
    QuestionPaper,
    SignedAuthToken,
)


class OfflinePackager:
    """Authority-side packager that encrypts question papers and signs centre tokens."""

    def __init__(self, authority_private_key_b64: str) -> None:
        self._authority_private_key_b64 = authority_private_key_b64

    def create_encrypted_package(
        self,
        paper: QuestionPaper,
        centre_id: str,
        aes_key_b64: str,
        package_id: Optional[str] = None,
        created_at: Optional[datetime] = None,
        sign_package: bool = True,
    ) -> EncryptedPackage:
        """Encrypt a QuestionPaper for a specific centre_id using AES-256-GCM."""
        pkg_id = package_id or f"PKG-{uuid.uuid4().hex[:12].upper()}"
        created_ts = ensure_utc(created_at) if created_at else utc_now()
        format_version = "1.0"
        algorithm = "AES-256-GCM"

        aad = build_package_aad(format_version, pkg_id, paper.exam_id, centre_id)
        plaintext = paper.model_dump_json().encode("utf-8")
        nonce_b64, ciphertext_b64 = encrypt_aes_gcm(aes_key_b64, plaintext, aad)

        package_sha256 = compute_package_sha256(
            format_version=format_version,
            package_id=pkg_id,
            exam_id=paper.exam_id,
            centre_id=centre_id,
            created_at_iso=created_ts.isoformat(),
            algorithm=algorithm,
            nonce_b64=nonce_b64,
            ciphertext_b64=ciphertext_b64,
        )

        package_signature_b64 = (
            sign_ed25519(self._authority_private_key_b64, package_sha256.encode("ascii"))
            if sign_package
            else None
        )

        return EncryptedPackage(
            format_version=format_version,
            package_id=pkg_id,
            exam_id=paper.exam_id,
            centre_id=centre_id,
            created_at=created_ts,
            algorithm=algorithm,
            nonce_b64=nonce_b64,
            ciphertext_b64=ciphertext_b64,
            package_sha256=package_sha256,
            package_signature_b64=package_signature_b64,
        )

    def issue_auth_token(
        self,
        exam_id: str,
        centre_id: str,
        ttl_minutes: int = 180,
        package_sha256: Optional[str] = None,
        allowed_window_start: Optional[datetime] = None,
        allowed_window_end: Optional[datetime] = None,
        issued_at: Optional[datetime] = None,
        token_id: Optional[str] = None,
    ) -> SignedAuthToken:
        """Issue an Ed25519-signed authorization token bound to a centre_id and exam_id."""
        now = ensure_utc(issued_at) if issued_at else utc_now()
        payload = AuthTokenPayload(
            token_id=token_id or f"TOK-{uuid.uuid4().hex[:12].upper()}",
            exam_id=exam_id,
            centre_id=centre_id,
            issued_at=now,
            expires_at=now + timedelta(minutes=ttl_minutes),
            allowed_window_start=ensure_utc(allowed_window_start)
            if allowed_window_start
            else None,
            allowed_window_end=ensure_utc(allowed_window_end) if allowed_window_end else None,
            package_sha256=package_sha256,
        )
        canonical_payload = canonical_json_bytes(payload.model_dump(mode="json"))
        signature_b64 = sign_ed25519(self._authority_private_key_b64, canonical_payload)
        return SignedAuthToken(payload=payload, signature_b64=signature_b64)

    @staticmethod
    def save_package(package: EncryptedPackage, path: str | Path) -> Path:
        """Persist an EncryptedPackage to disk as JSON (.ghostpkg)."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(package.model_dump_json(indent=2), encoding="utf-8")
        return target

    @staticmethod
    def save_token(token: SignedAuthToken, path: str | Path) -> Path:
        """Persist a SignedAuthToken to disk as JSON."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(token.model_dump_json(indent=2), encoding="utf-8")
        return target
