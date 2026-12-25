# CivicSlate Architecture

* **Status:** Experimental open-source base (not a production system or legal voting tool)
* **Stack:** Rust (`axum`, `tokio`, `sqlx`, `rayon`, `ed25519-dalek`), optional PostgreSQL

CivicSlate is a small backend and single-page web UI for exploring append-only voting records, chained Merkle audit snapshots, and read-only governance charters hashed with SHA-256.

---

## Implemented Layers

1. **Web UI (`static/index.html`, served on `GET /`):**
   * Single offline HTML file with zero external scripts, fonts, or CDN assets.
   * Four tabs: Voting, Charters & Documents, Discussion (demo/JSONB), and Audit & Treasury.
   * Generates a demo `nullifier` and random `zkp_proof_hex` in browser `localStorage` for local testing.
   * Verifies Merkle inclusion paths and document UTF-8 SHA-256 digests locally with Web Crypto (`crypto.subtle.digest`).
2. **HTTP API (`src/api/`):**
   * `GET /v1/proposals` — list proposals.
   * `POST /v1/proposals/:id/ballots` — submit or revote with `Idempotency-Key` and monotonic `sequence_num`.
   * `GET /v1/documents`, `GET /v1/documents/:id`, `GET /v1/documents/:id/versions/:version` — read-only versioned charters and governance texts with SHA-256 digests.
   * `GET /v1/audit/snapshots` — list snapshots from memory, PostgreSQL, or local `audit_out/*.json`.
   * `GET /v1/audit/receipt/:receipt_hash` — return receipt status and Merkle proof without exposing `nullifier`.
   * `GET /audit_out/:filename` — read-only allowlisted snapshot artifact serving.
   * `GET /metrics` — lock-free request status counters, ZKP check timings, and optional `audit_jobs` queue depth.
3. **Storage Backends (`src/store.rs`, `migrations/`):**
   * **Default (`memory-demo`):** zero-setup in-memory store with seeded proposals, demo ballots, and one Merkle snapshot signed with a dev Ed25519 seed. Data resets on exit.
   * **Optional (`postgres`):** PostgreSQL 15+ schema with an append-only `ballots` table enforced by trigger, `ballot_idempotency_keys`, `audit_jobs`, `audit_snapshots`, and the `effective_ballots` view.
4. **Cryptography & Audit Tools (`src/crypto/`, `src/worker/`, `src/bin/`):**
   * Canonical ballot serialization and SHA-256 Merkle tree (`0x00` leaf prefix, `0x01` node prefix, sorted leaf hashes, `duplicate_last` on odd levels).
   * `audit_worker` builds daily snapshots inside `REPEATABLE READ` transactions and writes JSON bundles to `./audit_out/`.
   * `audit_verify` verifies Ed25519 snapshot signatures and recomputes the Merkle root from leaf hashes.
   * `src/crypto/zkp.rs` isolates verification work in a bounded `rayon` pool with timeouts, but the verification check itself is a **format-only stub**.
5. **Request Hygiene (`src/api/logging.rs`, `src/api/rate_limit.rs`):**
   * Structured logs include only `request_id`, `method`, `path` (query stripped), `status`, `latency_ms`, and `outcome`.
   * In-memory three-tier rate limiting: `L1_EDGE`, `L2_NULLIFIER`, `L3_ZKP_PENALTY` (daily-rotated ephemeral salt).

---

## Code Layout

```text
src/
├── api/          # HTTP handlers, sanitized logging middleware, rate limiter, metrics
├── bin/          # audit_worker and audit_verify CLI tools
├── crypto/       # Merkle tree + proof checks, ZKP pool isolation (format stub)
├── db/           # Currently empty module placeholder
├── documents.rs  # Read-only versioned charters/documents store (SHA-256 of UTF-8 body)
├── error.rs      # API error mapping (hides internal DB error text)
├── identity/     # Unimplemented IdentityProvider trait placeholder
├── main.rs       # CLI/env selection between memory-demo and postgres modes
├── state.rs      # Shared AppState
├── store.rs      # In-memory demo store and AppBackend enum
└── worker/       # Background audit snapshot builder (local file publisher)
```

---

## Audit of Present vs. Missing Pieces

| Domain | Status in Repository |
| --- | --- |
| Laws / Charters / Governance Rules | Minimal read-only in-memory layer added (`src/documents.rs`, `/v1/documents*`) with version history and SHA-256 over the UTF-8 body. Not database-backed and no proposal-to-charter foreign keys yet. |
| Proposal Full Text / Attachments | Stored optionally as ad-hoc JSONB keys inside `proposals.diff_payload`. |
| Identity Records / Citizen Registry | **Missing (out of scope).** Only the unimplemented `IdentityProvider` trait exists in `src/identity/mod.rs`. |
| Voter Credential Issuance / KYC / PII | **Missing (out of scope).** No issuer, revocation list, PII tables, or authentication flow exist. |
| Zero-Knowledge Proofs (Groth16 / Semaphore) | **Stub only.** `src/crypto/zkp.rs` checks non-empty valid hex, non-empty `nullifier`, and non-nil `proposal_id`. |
| Discussion / Arguments | **Missing as first-class storage.** UI reads `proposals.diff_payload.arguments` or demo defaults; "support" buttons persist only in `localStorage`. |
| Treasury / Budget Ledger | **Missing as first-class storage.** `ballots.amount_minor_units` defaults to `0` and is unused by `POST /v1/proposals/:id/ballots`. UI reads `proposals.diff_payload.treasury_entries` or displays a placeholder. |
| Remote Object Storage (S3 / MinIO) | **Missing.** `audit_worker` writes only to local `./audit_out/`. |
| Key Management (Vault / HSM) | **Missing.** `audit_worker` and demo snapshot seeding use hardcoded development seed `[7u8; 32]` (`pilot-ed25519-1`). |
