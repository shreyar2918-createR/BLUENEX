"""Integrated Member 3 security package: AES-GCM, Key Vault, Shamir shares, Trustee Quorum, Dual-Boss Firewall, Split Storage, Audit Chain."""

from app.modules.security.aes_gcm import (
    canonical_json_bytes,
    decrypt_aes_gcm,
    derive_session_crypto_material,
    encrypt_aes_gcm,
    export_ed25519_public_b64,
    generate_aes256_key,
    reconstruct_master_key,
)
from app.modules.security.audit_logger import get_security_audit_logger
from app.modules.security.dual_boss_firewall import get_dual_boss_firewall
from app.modules.security.key_vault import combine_shares, get_key_vault, split_secret
from app.modules.security.split_storage import get_split_storage_engine
from app.modules.security.trustee_quorum import get_trustee_quorum_manager

__all__ = [
    "canonical_json_bytes",
    "combine_shares",
    "decrypt_aes_gcm",
    "derive_session_crypto_material",
    "encrypt_aes_gcm",
    "export_ed25519_public_b64",
    "generate_aes256_key",
    "get_dual_boss_firewall",
    "get_key_vault",
    "get_security_audit_logger",
    "get_split_storage_engine",
    "get_trustee_quorum_manager",
    "reconstruct_master_key",
    "split_secret",
]
