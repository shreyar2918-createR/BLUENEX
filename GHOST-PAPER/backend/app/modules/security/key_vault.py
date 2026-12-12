"""Backend-only key vault and GF(256) Shamir secret sharing (integrated from ghost_paper.offline_system.shamir)."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
from dataclasses import dataclass, field
from threading import Lock
from typing import Sequence

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.modules.security.aes_gcm import decrypt_aes_gcm, encrypt_aes_gcm, generate_aes256_key

_GF256_POLY = 0x11B


def _gf_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= _GF256_POLY & 0xFF
        b >>= 1
    return res


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("Zero has no multiplicative inverse in GF(256).")
    res = 1
    base = a
    exp = 254
    while exp > 0:
        if exp & 1:
            res = _gf_mul(res, base)
        base = _gf_mul(base, base)
        exp >>= 1
    return res


def split_secret(secret: bytes, threshold: int = 3, num_shares: int = 5) -> list[tuple[int, bytes]]:
    """Split a secret byte string into `num_shares` with `threshold` required to recover."""
    if not secret:
        raise ValueError("Secret must not be empty.")
    if not (1 <= threshold <= num_shares <= 255):
        raise ValueError("Require 1 <= threshold <= num_shares <= 255.")

    shares = [bytearray(len(secret)) for _ in range(num_shares)]
    for byte_idx, secret_byte in enumerate(secret):
        coeffs = [secret_byte, *os.urandom(threshold - 1)]
        for share_idx in range(num_shares):
            x = share_idx + 1
            y = 0
            for coeff in reversed(coeffs):
                y = _gf_mul(y, x) ^ coeff
            shares[share_idx][byte_idx] = y
    return [(i + 1, bytes(shares[i])) for i in range(num_shares)]


def combine_shares(shares: Sequence[tuple[int, bytes]]) -> bytes:
    """Reconstruct a secret from `threshold` or more (index, share_bytes) pairs."""
    if not shares:
        raise ValueError("At least one share is required.")
    xs = [idx for idx, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("Share indices must be unique.")
    if any(not (1 <= x <= 255) for x in xs):
        raise ValueError("Share indices must be in 1..255.")
    length = len(shares[0][1])
    if length == 0 or any(len(s) != length for _, s in shares):
        raise ValueError("All shares must be non-empty and of equal length.")

    lagrange_at_zero: list[int] = []
    for i, x_i in enumerate(xs):
        num = 1
        den = 1
        for j, x_j in enumerate(xs):
            if i == j:
                continue
            num = _gf_mul(num, x_j)
            den = _gf_mul(den, x_i ^ x_j)
        lagrange_at_zero.append(_gf_mul(num, _gf_inv(den)))

    secret = bytearray(length)
    for byte_idx in range(length):
        acc = 0
        for share_pos, (_, share_bytes) in enumerate(shares):
            acc ^= _gf_mul(share_bytes[byte_idx], lagrange_at_zero[share_pos])
        secret[byte_idx] = acc
    return bytes(secret)


@dataclass
class WrappedPaperKey:
    paper_id: str
    wrapped_dek_nonce_b64: str
    wrapped_dek_ciphertext_b64: str
    trustee_share_indices: list[int]
    wrapped_shares: dict[int, tuple[str, str]]  # trustee index -> (nonce_b64, wrapped_share_b64)


class BackendKeyVault:
    """Backend-only key vault for DEK/KEK wrapping, Shamir shares, and offline authority Ed25519 keys."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._lock = Lock()
        self._settings = settings or get_settings()
        self._ephemeral_kek = secrets.token_bytes(32)
        self._authority_private_key = Ed25519PrivateKey.generate()
        self._paper_keys: dict[str, WrappedPaperKey] = {}

    def _get_kek(self) -> bytes:
        secret = self._settings.master_kek_secret
        if secret and secret.strip():
            return hashlib.sha256(secret.strip().encode("utf-8")).digest()
        if self._settings.is_production:
            raise RuntimeError("MASTER_KEK_SECRET must be configured in production")
        # Derive consistent local dev vault KEK when running SQLite persistence
        db_key = getattr(get_db(), "_at_rest_key", b"")
        if len(db_key) == 32:
            return db_key
        return self._ephemeral_kek

    def configure_and_reload(self, settings: Settings) -> None:
        self._settings = settings
        db = get_db()
        auth_rows = db.load_namespace("vault_authority_key")
        if auth_rows:
            _, data = auth_rows[0]
            raw_priv = base64.b64decode(data["private_bytes_b64"], validate=True)
            self._authority_private_key = Ed25519PrivateKey.from_private_bytes(raw_priv)
        else:
            raw_priv = self._authority_private_key.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
            db.save_item(
                "vault_authority_key",
                "authority",
                {"private_bytes_b64": base64.b64encode(raw_priv).decode("ascii")},
                encrypt_at_rest=True,
            )

        key_rows = db.load_namespace("vault_paper_keys")
        with self._lock:
            self._paper_keys.clear()
            for pid, p_data in key_rows:
                wrapped_shares = {
                    int(k): (str(v[0]), str(v[1]))
                    for k, v in p_data["wrapped_shares"].items()
                }
                self._paper_keys[pid] = WrappedPaperKey(
                    paper_id=p_data["paper_id"],
                    wrapped_dek_nonce_b64=p_data["wrapped_dek_nonce_b64"],
                    wrapped_dek_ciphertext_b64=p_data["wrapped_dek_ciphertext_b64"],
                    trustee_share_indices=list(p_data["trustee_share_indices"]),
                    wrapped_shares=wrapped_shares,
                )

    @property
    def authority_private_key(self) -> Ed25519PrivateKey:
        return self._authority_private_key

    @property
    def authority_public_key(self) -> Ed25519PublicKey:
        return self._authority_private_key.public_key()

    def provision_paper_key(
        self,
        paper_id: str,
        *,
        threshold: int = 3,
        total_shares: int = 5,
    ) -> bytes:
        """Generate an AES-256 DEK, wrap it under KEK, and split encrypted Shamir shares on backend."""
        dek = generate_aes256_key()
        kek = self._get_kek()
        aad = f"vault:dek:{paper_id}".encode("utf-8")
        nonce_b64, wrapped_ct_b64 = encrypt_aes_gcm(kek, dek, aad)

        raw_shares = split_secret(dek, threshold=threshold, num_shares=total_shares)
        wrapped_shares: dict[int, tuple[str, str]] = {}
        for idx, share_bytes in raw_shares:
            share_aad = f"vault:share:{paper_id}:{idx}".encode("utf-8")
            wrapped_shares[idx] = encrypt_aes_gcm(kek, share_bytes, share_aad)

        record = WrappedPaperKey(
            paper_id=paper_id,
            wrapped_dek_nonce_b64=nonce_b64,
            wrapped_dek_ciphertext_b64=wrapped_ct_b64,
            trustee_share_indices=list(wrapped_shares.keys()),
            wrapped_shares=wrapped_shares,
        )
        with self._lock:
            self._paper_keys[paper_id] = record
        get_db().save_item(
            "vault_paper_keys",
            paper_id,
            {
                "paper_id": record.paper_id,
                "wrapped_dek_nonce_b64": record.wrapped_dek_nonce_b64,
                "wrapped_dek_ciphertext_b64": record.wrapped_dek_ciphertext_b64,
                "trustee_share_indices": record.trustee_share_indices,
                "wrapped_shares": {str(k): list(v) for k, v in record.wrapped_shares.items()},
            },
            encrypt_at_rest=True,
        )
        return dek

    def unwrap_paper_key(self, paper_id: str) -> bytes:
        """Unwrap the backend-only AES-256 DEK for internal sealing or authorized release."""
        with self._lock:
            record = self._paper_keys.get(paper_id)
        if record is None:
            raise KeyError(f"No vaulted key provisioned for paper '{paper_id}'.")
        kek = self._get_kek()
        aad = f"vault:dek:{paper_id}".encode("utf-8")
        return decrypt_aes_gcm(
            kek, record.wrapped_dek_nonce_b64, record.wrapped_dek_ciphertext_b64, aad
        )

    def reconstruct_from_quorum_indices(self, paper_id: str, indices: list[int]) -> bytes:
        """Reconstruct a paper's DEK from `threshold` trustee share indices purely inside backend."""
        with self._lock:
            record = self._paper_keys.get(paper_id)
        if record is None:
            raise KeyError(f"No vaulted key provisioned for paper '{paper_id}'.")
        kek = self._get_kek()
        shares: list[tuple[int, bytes]] = []
        for idx in indices:
            pair = record.wrapped_shares.get(idx)
            if pair is None:
                raise KeyError(f"Share index {idx} missing for paper '{paper_id}'.")
            nonce_b64, ct_b64 = pair
            share_aad = f"vault:share:{paper_id}:{idx}".encode("utf-8")
            shares.append((idx, decrypt_aes_gcm(kek, nonce_b64, ct_b64, share_aad)))
        return combine_shares(shares)

    def reset_for_tests(self) -> None:
        with self._lock:
            self._paper_keys.clear()
        get_db().clear_namespace("vault_paper_keys")
        get_db().clear_namespace("vault_authority_key")


_key_vault = BackendKeyVault()


def get_key_vault() -> BackendKeyVault:
    return _key_vault
