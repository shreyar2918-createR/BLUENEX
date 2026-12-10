"""Pure-Python Shamir's Secret Sharing over GF(256) for AES-256 key splitting."""

from __future__ import annotations

import os
from typing import Sequence

from .crypto_utils import b64url_decode, b64url_encode

_GF256_POLY = 0x11B  # AES irreducible polynomial x^8 + x^4 + x^3 + x + 1


def _gf_mul(a: int, b: int) -> int:
    """Multiply two elements in GF(256)."""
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
    """Return multiplicative inverse of a != 0 in GF(256) via a^254."""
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


def split_secret(
    secret: bytes,
    threshold: int = 2,
    num_shares: int = 3,
) -> list[tuple[int, bytes]]:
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

    # Precompute Lagrange basis coefficients at x = 0: l_i(0) = prod_{j!=i} x_j / (x_i ^ x_j)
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


def split_aes256_key(
    aes_key_b64: str,
    threshold: int = 2,
    num_shares: int = 3,
) -> list[dict[str, str | int]]:
    """Split a base64url-encoded 32-byte AES-256 key into JSON-serializable shares."""
    key_bytes = b64url_decode(aes_key_b64)
    if len(key_bytes) != 32:
        raise ValueError("AES-256 key must decode to exactly 32 bytes.")
    raw_shares = split_secret(key_bytes, threshold=threshold, num_shares=num_shares)
    return [{"index": idx, "share_b64": b64url_encode(data)} for idx, data in raw_shares]


def combine_aes256_shares(shares: Sequence[tuple[int, str]]) -> str:
    """Reconstruct a base64url-encoded AES-256 key from (index, share_b64) pairs."""
    decoded = [(idx, b64url_decode(share_b64)) for idx, share_b64 in shares]
    secret = combine_shares(decoded)
    if len(secret) != 32:
        raise ValueError("Reconstructed key must be 32 bytes.")
    return b64url_encode(secret)
