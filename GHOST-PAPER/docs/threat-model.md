# Threat Model (Foundation Controls)

1. **Privilege Escalation:** Mitigated by verifying Firebase ID token custom claims (`check_revoked=True`) server-side on every protected FastAPI route (`require_roles(...)`) and denying client writes to protected Firestore collections.
2. **Key & Plaintext Exposure:** AES-256-GCM data encryption keys, master key-encryption keys, and offline bundle signing keys remain exclusively on the backend (`modules/security/`) and are excluded from all API schemas and frontend bundles.
3. **Single-Insider Release:** Multi-trustee quorum threshold (`>= 2` distinct trustees) enforced in `modules/security/` before any release authorization or offline bundle generation.
4. **Premature / Wrong-Centre Offline Decryption:** Offline bundles are bound to `centre_id`, `valid_from_utc` / `valid_until_utc`, SHA-256 integrity hash, and backend cryptographic signature.
