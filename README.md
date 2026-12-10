# Dual-Boss Protected Question Paper Firewall

A **block-all-by-default reverse-proxy firewall** and **cryptographic question-paper pipeline** that combines:
1. **Dual-Boss Synchronous Authentication (`ak_dualboss_...`)**: Boss 1 (`ENC_B1_...`) and Boss 2 (`ENC_B2_...`) must authenticate within a 5-second window (`SYNC_WINDOW_MS`) to reconstruct the 256-bit master key in RAM (`buf1 ^ buf2`) and open a short-lived session (`SESSION_TTL_MS`, default 5 minutes).
2. **Page-Split & Multi-Server Distribution (`ak_splitstore_...`)**: Splits PDF (via `pdf-lib`) or JSON papers page-by-page, auto-generates realistic decoy papers, signs authentic pages with HKDF-derived **HMAC-SHA256 watermarks + Ed25519 signatures**, encrypts **all** shards (real and decoy alike) with **AES-256-GCM**, and shuffles them across 4 isolated HTTP storage servers (`server_1`–`server_4`).
3. **Server Merge & Combine (`ak_combine_...`)**: Pulls all scattered shards (real + decoys together) in parallel from all isolated servers and decrypts them in session RAM.
4. **Original vs. Duplicate Filter (`ak_verify_...`)**: Verifies cryptographic watermarks and Ed25519 signatures to isolate authentic pages from decoy/tampered shards and reassembles the original PDF or JSON paper.
5. **Block-All-By-Default Website Reverse Proxy**: All traffic to your upstream website (`UPSTREAM_URL`) is blocked (`401 LOCKED`) unless an active Dual-Boss `sessionToken` is presented. Forwarded requests carry HMAC-signed `x-firewall-verified` headers so your website backend can verify requests originated from the firewall.

> **Security Warning:** Rotate the sample API keys and encrypted boss codes in `.env` before deploying to production, and keep `.env` out of version control.

## Quick Start

```bash
npm install
# Terminal 1: Start sample upstream website backend (or point UPSTREAM_URL in .env to your real website)
npm run start:sample-upstream

# Terminal 2: Start the firewall + 4 isolated local storage servers (ports 4001-4004)
npm start
```

Run the automated end-to-end test suite:

```bash
npm test
```

## API Endpoints

| Endpoint | Gate / Required Keys | Purpose |
| --- | --- | --- |
| `GET /health` | Public | Health check |
| `POST /api/boss-unlock` | `DUAL_BOSS_API_KEY` + `ENC_B1_...` / `ENC_B2_...` | Concurrent Dual-Boss unlock (5s window) -> returns `sessionToken` |
| `GET /api/boss-status` | `Bearer <sessionToken>` | Check remaining session TTL |
| `POST /api/boss-logout` | `Bearer <sessionToken>` | Zero `masterKey` in RAM & re-lock firewall |
| `POST /api/paper/split` | `Bearer <sessionToken>` + `x-split-key` (`SPLIT_STORE_API_KEY`) | Split PDF/JSON + generate decoys + encrypt + distribute to 4 servers |
| `POST /api/paper/combine` | `Bearer <sessionToken>` + `x-combine-key` (`COMBINE_API_KEY`) | Pull & decrypt all real + decoy shards -> returns `bundleId` |
| `POST /api/paper/verify` | `Bearer <sessionToken>` + `x-verify-key` (`VERIFY_API_KEY`) | Filter decoys via HMAC + Ed25519 & reassemble authentic paper |
| `POST /api/paper/retrieve` | `Bearer <sessionToken>` + `x-combine-key` + `x-verify-key` | Atomic combine + verify (`?download=pdf` for raw PDF stream) |
| `DELETE /api/paper/:paperId` | `Bearer <sessionToken>` + `x-split-key` | Purge all shards for a paper across all 4 servers |
| `/*` (All other routes) | `Bearer <sessionToken>` | Reverse-proxied to `UPSTREAM_URL` with signed firewall headers |
