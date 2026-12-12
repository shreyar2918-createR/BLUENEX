"""AES-256-GCM encryption, HKDF-SHA256 subkey derivation, and Ed25519 shard verification."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_HEX_64_RE = re.compile(r"^[0-9a-fA-F]{64}$")


def generate_aes256_key() -> bytes:
    """Return 32 cryptographically random bytes for AES-256-GCM."""
    return os.urandom(32)


def encrypt_aes_gcm(key_32: bytes, plaintext: bytes, aad: bytes) -> tuple[str, str]:
    """Encrypt bytes with AES-256-GCM and a fresh 96-bit nonce; return (nonce_b64, ciphertext_b64)."""
    if len(key_32) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    nonce = os.urandom(12)
    ciphertext = AESGCM(key_32).encrypt(nonce, plaintext, aad)
    return base64.b64encode(nonce).decode("ascii"), base64.b64encode(ciphertext).decode("ascii")


def decrypt_aes_gcm(key_32: bytes, nonce_b64: str, ciphertext_b64: str, aad: bytes) -> bytes:
    """Decrypt AES-256-GCM payload with AAD verification."""
    if len(key_32) != 32:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    nonce = base64.b64decode(nonce_b64, validate=True)
    ciphertext = base64.b64decode(ciphertext_b64, validate=True)
    return AESGCM(key_32).decrypt(nonce, ciphertext, aad)


def reconstruct_master_key(code1: str, code2: str) -> bytes:
    """Port of Member 3 XOR Dual-Boss 256-bit key reconstruction."""
    hex1 = re.sub(r"^ENC_B[12]_", "", code1.strip())
    hex2 = re.sub(r"^ENC_B[12]_", "", code2.strip())
    if not _HEX_64_RE.match(hex1) or not _HEX_64_RE.match(hex2):
        raise ValueError(
            "Encrypted boss codes must contain 64 hex characters (256 bits) after optional ENC_B1_/ENC_B2_ prefix."
        )
    buf1 = bytes.fromhex(hex1)
    buf2 = bytes.fromhex(hex2)
    return bytes(a ^ b for a, b in zip(buf1, buf2, strict=True))


@dataclass
class SessionCryptoMaterial:
    encryption_key: bytes
    watermark_key: bytes
    ed25519_private_key: Ed25519PrivateKey
    ed25519_public_key: Ed25519PublicKey


def derive_session_crypto_material(master_key: bytes, paper_id: str) -> SessionCryptoMaterial:
    """Derive HKDF-SHA256 subkeys (encryptionKey, watermarkKey, Ed25519 pair) per paper_id."""
    if len(master_key) != 32:
        raise ValueError("Dual-Boss master_key must be 32 bytes.")
    salt = hashlib.sha256(f"paper-firewall:{paper_id}".encode("utf-8")).digest()

    encryption_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"aes-256-gcm-page-encryption",
    ).derive(master_key)
    watermark_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"hmac-sha256-watermark",
    ).derive(master_key)
    ed_seed = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"ed25519-page-signature",
    ).derive(master_key)

    ed_priv = Ed25519PrivateKey.from_private_bytes(ed_seed)
    ed_pub = ed_priv.public_key()
    return SessionCryptoMaterial(
        encryption_key=encryption_key,
        watermark_key=watermark_key,
        ed25519_private_key=ed_priv,
        ed25519_public_key=ed_pub,
    )


def sign_authentic_shard(
    *,
    paper_id: str,
    page_index: int,
    total_pages: int,
    content_bytes: bytes,
    material: SessionCryptoMaterial,
    fmt: str = "json",
) -> dict[str, str]:
    content_sha256 = hashlib.sha256(content_bytes).hexdigest()
    canonical = f"{paper_id}|{page_index}|{total_pages}|{fmt}|{content_sha256}|AUTHENTIC_ORIGINAL".encode(
        "utf-8"
    )
    watermark_hmac = hmac.new(material.watermark_key, canonical, hashlib.sha256).hexdigest()
    ed25519_sig = base64.b64encode(material.ed25519_private_key.sign(canonical)).decode("ascii")
    return {
        "contentSha256": content_sha256,
        "watermarkHmac": watermark_hmac,
        "ed25519Signature": ed25519_sig,
    }


def verify_authentic_shard(
    payload: dict[str, Any],
    material: SessionCryptoMaterial,
) -> tuple[bool, str]:
    sig_obj = payload.get("signature")
    content_b64 = payload.get("contentBase64")
    if not isinstance(content_b64, str) or not isinstance(sig_obj, dict):
        return False, "MISSING_SIGNATURE_FIELDS"

    try:
        content_bytes = base64.b64decode(content_b64, validate=True)
    except Exception:
        return False, "INVALID_CONTENT_ENCODING"

    computed_hash = hashlib.sha256(content_bytes).hexdigest()
    if not hmac.compare_digest(computed_hash, str(sig_obj.get("contentSha256", ""))):
        return False, "CONTENT_HASH_MISMATCH"

    canonical = (
        f"{payload.get('paperId')}|{payload.get('pageIndex')}|{payload.get('totalPages')}|"
        f"{payload.get('format', 'json')}|{computed_hash}|AUTHENTIC_ORIGINAL"
    ).encode("utf-8")

    expected_hmac = hmac.new(material.watermark_key, canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected_hmac, str(sig_obj.get("watermarkHmac", ""))):
        return False, "WATERMARK_HMAC_INVALID"

    try:
        sig_bytes = base64.b64decode(str(sig_obj.get("ed25519Signature", "")), validate=True)
        material.ed25519_public_key.verify(sig_bytes, canonical)
    except (InvalidSignature, ValueError):
        return False, "ED25519_SIGNATURE_INVALID"

    return True, "VERIFIED_AUTHENTIC"


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def export_ed25519_public_b64(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
