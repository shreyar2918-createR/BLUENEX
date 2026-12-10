"""Cryptographic primitives and canonical serialization helpers for offline packages."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def b64url_encode(data: bytes) -> str:
    """Encode bytes using URL-safe base64 without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(encoded: str) -> bytes:
    """Decode URL-safe base64 string (with or without padding)."""
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize a JSON-compatible object deterministically for hashing and signing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def utc_now() -> datetime:
    """Return current timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def ensure_utc(dt: datetime) -> datetime:
    """Normalize naive datetimes to UTC and convert aware datetimes to UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def generate_ed25519_keypair() -> tuple[str, str]:
    """Generate an Ed25519 keypair and return (private_key_b64, public_key_b64)."""
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    priv_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return b64url_encode(priv_bytes), b64url_encode(pub_bytes)


def load_ed25519_private_key(private_key_b64: str) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from base64url raw bytes."""
    return Ed25519PrivateKey.from_private_bytes(b64url_decode(private_key_b64))


def load_ed25519_public_key(public_key_b64: str) -> Ed25519PublicKey:
    """Load an Ed25519 public key from base64url raw bytes."""
    return Ed25519PublicKey.from_public_bytes(b64url_decode(public_key_b64))


def sign_ed25519(private_key_b64: str, message: bytes) -> str:
    """Sign raw message bytes using Ed25519 and return base64url signature."""
    key = load_ed25519_private_key(private_key_b64)
    return b64url_encode(key.sign(message))


def verify_ed25519(public_key_b64: str, message: bytes, signature_b64: str) -> bool:
    """Verify an Ed25519 base64url signature against message bytes."""
    try:
        key = load_ed25519_public_key(public_key_b64)
        key.verify(b64url_decode(signature_b64), message)
        return True
    except (InvalidSignature, ValueError):
        return False


def generate_aes256_key() -> str:
    """Generate a random 32-byte AES-256 key encoded as base64url."""
    return b64url_encode(os.urandom(32))


def build_package_aad(format_version: str, package_id: str, exam_id: str, centre_id: str) -> bytes:
    """Construct Additional Authenticated Data binding ciphertext to package identity."""
    return canonical_json_bytes(
        {
            "format_version": format_version,
            "package_id": package_id,
            "exam_id": exam_id,
            "centre_id": centre_id,
        }
    )


def compute_package_sha256(
    format_version: str,
    package_id: str,
    exam_id: str,
    centre_id: str,
    created_at_iso: str,
    algorithm: str,
    nonce_b64: str,
    ciphertext_b64: str,
) -> str:
    """Compute deterministic SHA-256 hex digest over package envelope fields."""
    digest_input = canonical_json_bytes(
        {
            "format_version": format_version,
            "package_id": package_id,
            "exam_id": exam_id,
            "centre_id": centre_id,
            "created_at": created_at_iso,
            "algorithm": algorithm,
            "nonce_b64": nonce_b64,
            "ciphertext_b64": ciphertext_b64,
        }
    )
    return hashlib.sha256(digest_input).hexdigest()


def encrypt_aes_gcm(aes_key_b64: str, plaintext: bytes, aad: bytes) -> tuple[str, str]:
    """Encrypt plaintext with AES-256-GCM and return (nonce_b64, ciphertext_b64)."""
    key_bytes = b64url_decode(aes_key_b64)
    if len(key_bytes) != 32:
        raise ValueError("AES-256 key must decode to exactly 32 bytes.")
    nonce = os.urandom(12)
    ciphertext = AESGCM(key_bytes).encrypt(nonce, plaintext, aad)
    return b64url_encode(nonce), b64url_encode(ciphertext)


def decrypt_aes_gcm(aes_key_b64: str, nonce_b64: str, ciphertext_b64: str, aad: bytes) -> bytes:
    """Decrypt AES-256-GCM ciphertext and verify AAD integrity."""
    key_bytes = b64url_decode(aes_key_b64)
    if len(key_bytes) != 32:
        raise ValueError("AES-256 key must decode to exactly 32 bytes.")
    nonce = b64url_decode(nonce_b64)
    ciphertext = b64url_decode(ciphertext_b64)
    return AESGCM(key_bytes).decrypt(nonce, ciphertext, aad)
