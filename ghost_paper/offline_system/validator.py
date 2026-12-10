"""Offline validator for encrypted question-paper packages and signed centre tokens."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Optional

from cryptography.exceptions import InvalidTag
from pydantic import ValidationError

from .crypto_utils import (
    build_package_aad,
    canonical_json_bytes,
    compute_package_sha256,
    decrypt_aes_gcm,
    ensure_utc,
    utc_now,
    verify_ed25519,
)
from .models import (
    EncryptedPackage,
    QuestionPaper,
    SignedAuthToken,
    ValidationResult,
    ValidationStatus,
)


class OfflinePackageValidator:
    """Exam-centre offline validator that verifies tokens, centre IDs, and decrypts papers."""

    def __init__(
        self,
        authority_public_key_b64: str,
        require_package_signature: bool = True,
    ) -> None:
        self._authority_public_key_b64 = authority_public_key_b64
        self._require_package_signature = require_package_signature

    def validate_and_decrypt(
        self,
        package: EncryptedPackage,
        token: SignedAuthToken,
        expected_centre_id: str,
        aes_key_b64: str,
        expected_exam_id: Optional[str] = None,
        current_time: Optional[datetime] = None,
    ) -> ValidationResult:
        """Verify authorization token, centre binding, package integrity, and decrypt paper."""
        now = ensure_utc(current_time) if current_time else utc_now()

        def fail(status: ValidationStatus, reason: str) -> ValidationResult:
            return ValidationResult(
                valid=False,
                status_code=status,
                reason=reason,
                centre_id=expected_centre_id,
                exam_id=package.exam_id,
                package_id=package.package_id,
                validated_at=now,
                paper=None,
            )

        # 1. Verify Ed25519 signature on the authorization token
        canonical_payload = canonical_json_bytes(token.payload.model_dump(mode="json"))
        if not verify_ed25519(
            self._authority_public_key_b64, canonical_payload, token.signature_b64
        ):
            return fail(
                ValidationStatus.INVALID_TOKEN_SIGNATURE,
                "Authorization token signature verification failed.",
            )

        # 2. Verify centre ID binding across caller, token, and package
        if token.payload.centre_id != expected_centre_id or package.centre_id != expected_centre_id:
            return fail(
                ValidationStatus.CENTRE_ID_MISMATCH,
                (
                    f"Centre ID mismatch: expected '{expected_centre_id}', "
                    f"token has '{token.payload.centre_id}', "
                    f"package has '{package.centre_id}'."
                ),
            )

        # 3. Verify exam ID binding
        if token.payload.exam_id != package.exam_id or (
            expected_exam_id is not None and package.exam_id != expected_exam_id
        ):
            return fail(
                ValidationStatus.EXAM_ID_MISMATCH,
                (
                    f"Exam ID mismatch: token='{token.payload.exam_id}', "
                    f"package='{package.exam_id}', expected='{expected_exam_id}'."
                ),
            )

        # 4. Verify token temporal validity & optional exam unlock window
        issued_at = ensure_utc(token.payload.issued_at)
        expires_at = ensure_utc(token.payload.expires_at)
        if now < issued_at:
            return fail(
                ValidationStatus.TOKEN_NOT_YET_VALID,
                f"Authorization token is not valid until {issued_at.isoformat()}.",
            )
        if now > expires_at:
            return fail(
                ValidationStatus.TOKEN_EXPIRED,
                f"Authorization token expired at {expires_at.isoformat()}.",
            )

        if token.payload.allowed_window_start is not None:
            window_start = ensure_utc(token.payload.allowed_window_start)
            if now < window_start:
                return fail(
                    ValidationStatus.OUTSIDE_EXAM_WINDOW,
                    f"Exam unlock window opens at {window_start.isoformat()}.",
                )
        if token.payload.allowed_window_end is not None:
            window_end = ensure_utc(token.payload.allowed_window_end)
            if now > window_end:
                return fail(
                    ValidationStatus.OUTSIDE_EXAM_WINDOW,
                    f"Exam unlock window closed at {window_end.isoformat()}.",
                )

        # 5. Verify package SHA-256 integrity and optional token package binding
        computed_sha256 = compute_package_sha256(
            format_version=package.format_version,
            package_id=package.package_id,
            exam_id=package.exam_id,
            centre_id=package.centre_id,
            created_at_iso=ensure_utc(package.created_at).isoformat(),
            algorithm=package.algorithm,
            nonce_b64=package.nonce_b64,
            ciphertext_b64=package.ciphertext_b64,
        )
        if computed_sha256 != package.package_sha256:
            return fail(
                ValidationStatus.PACKAGE_INTEGRITY_FAILED,
                "Package SHA-256 checksum mismatch; package may have been tampered with.",
            )

        if (
            token.payload.package_sha256 is not None
            and token.payload.package_sha256 != package.package_sha256
        ):
            return fail(
                ValidationStatus.PACKAGE_INTEGRITY_FAILED,
                "Token package_sha256 does not match this encrypted package.",
            )

        # 6. Verify authority signature on the package digest
        if self._require_package_signature and not package.package_signature_b64:
            return fail(
                ValidationStatus.INVALID_PACKAGE_SIGNATURE,
                "Package signature is required but missing.",
            )
        if package.package_signature_b64 is not None:
            if not verify_ed25519(
                self._authority_public_key_b64,
                package.package_sha256.encode("ascii"),
                package.package_signature_b64,
            ):
                return fail(
                    ValidationStatus.INVALID_PACKAGE_SIGNATURE,
                    "Package authority signature verification failed.",
                )

        # 7. Decrypt AES-256-GCM payload with AAD bound to centre_id & exam_id
        aad = build_package_aad(
            package.format_version, package.package_id, package.exam_id, package.centre_id
        )
        try:
            plaintext = decrypt_aes_gcm(
                aes_key_b64, package.nonce_b64, package.ciphertext_b64, aad
            )
            paper = QuestionPaper.model_validate_json(plaintext.decode("utf-8"))
        except (InvalidTag, ValueError, ValidationError) as exc:
            return fail(
                ValidationStatus.DECRYPTION_FAILED,
                f"Failed to decrypt or parse question paper: {exc}",
            )

        return ValidationResult(
            valid=True,
            status_code=ValidationStatus.VALID,
            reason="Package integrity, signature, and centre authorization verified.",
            centre_id=expected_centre_id,
            exam_id=package.exam_id,
            package_id=package.package_id,
            validated_at=now,
            paper=paper,
        )

    @staticmethod
    def load_package(path: str | Path) -> EncryptedPackage:
        """Load an EncryptedPackage from a .ghostpkg JSON file."""
        return EncryptedPackage.model_validate_json(Path(path).read_text(encoding="utf-8"))

    @staticmethod
    def load_token(path: str | Path) -> SignedAuthToken:
        """Load a SignedAuthToken from a JSON file."""
        return SignedAuthToken.model_validate_json(Path(path).read_text(encoding="utf-8"))
