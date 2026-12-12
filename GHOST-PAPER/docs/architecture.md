# CIPHERVAULT Architecture

## High-Level Trust Boundary
- **Frontend (`frontend/`):** Role-scoped React SPA using Firebase Auth ID tokens. Never receives encryption keys, trustee key shares, or signing keys.
- **Backend (`backend/`):** Trusted FastAPI service enforcing Firebase ID token verification and custom-claim RBAC, hosting all cryptographic operations, multi-trustee release gating, AI leak tracing, and offline bundle signing.
- **Firebase (`firebase/`):** Firebase Authentication (identity + custom `role` claim) and Cloud Firestore (metadata, audit logs, and workflow state with client writes blocked on sensitive collections).
