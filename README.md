# CivicSlate

Experimental open-source network democracy base written in Rust (`axum`, `tokio`, `sqlx`, `rayon`, `ed25519-dalek`) with a single-file offline web UI and optional PostgreSQL storage.

> **Provenance:** This experimental base repository was generated with **Gemini** (Google DeepMind) as a starting point for community and AI-assisted iteration. It is **not** a startup product, MVP, or production voting system.

* Architecture & audit table: [`ARCHITECTURE.md`](ARCHITECTURE.md)
* Contributor / agent notes: [`AGENT_HANDOFF.md`](AGENT_HANDOFF.md)

---

## Known Limitations

Do not use this codebase for real elections or sensitive governance decisions.

* **ZKP verification is a format stub (`src/crypto/zkp.rs`).** It checks only that `zkp_proof_hex` is non-empty valid hex, `nullifier` is non-empty, and `proposal_id` is non-nil. No Groth16, Semaphore, or membership-proof cryptography is implemented.
* **No PII, KYC, or credential issuance.** The base experiment intentionally excludes citizen registries, identity verification, biometrics, authentication sessions, and voter credential issuers. `src/identity/mod.rs` contains only an unimplemented `IdentityProvider` trait placeholder.
* **No real discussion or treasury storage.** The UI's Discussion and Budget/Treasury panels read optional ad-hoc keys from `proposals.diff_payload` or show demo placeholders. "Support" toggles persist only in browser `localStorage`.
* **Development signing key & local files.** Both `audit_worker` and demo snapshot seeding use the hardcoded dev Ed25519 seed `[7u8; 32]` (`pilot-ed25519-1`). `audit_worker` writes only to local `./audit_out/` (no S3/MinIO publisher exists).
* **Ephemeral default mode.** Out-of-the-box startup runs in `memory-demo` mode and resets on process exit. New ballots cast during a demo session stay `PENDING_SNAPSHOT` unless you use PostgreSQL + `audit_worker`.

---

## Quick Start (Zero Setup, No PostgreSQL or Docker)

```bash
cargo run
```

This starts CivicSlate on `http://127.0.0.1:8080` in `memory-demo` mode with:

* 3 seeded demo proposals (open with revote, open single-vote, and closed/tallied)
* 3 seeded demo ballots covered by 1 Merkle snapshot signed with the dev Ed25519 key
* 3 read-only versioned charters/documents served from `GET /v1/documents*` with SHA-256 digests over the UTF-8 body
* A sample verifiable `receipt_hash` printed on startup so you can test the Audit tab immediately

Environment variables:

* `BIND_ADDR` — bind address (default: `127.0.0.1:8080`)
* `CIVIC_SLATE_MODE` — `demo` or `postgres` (defaults to `postgres` when `DATABASE_URL` is set, otherwise `demo`)
* `DATABASE_URL` — PostgreSQL connection string (enables persistent storage and `audit_worker`)
* `AUDIT_DATABASE_URL` — optional separate PostgreSQL pool URL for audit reads and `GET /metrics`

---

## HTTP Endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Single-page offline HTML UI (no external assets) |
| `GET` | `/v1/proposals` | List proposals |
| `POST` | `/v1/proposals/:id/ballots` | Submit or revote (requires UUID `Idempotency-Key` header) |
| `GET` | `/v1/documents` | List read-only charters/rules with latest version and SHA-256 digest |
| `GET` | `/v1/documents/:id` | Fetch a read-only document with full version history |
| `GET` | `/v1/documents/:id/versions/:version` | Fetch one immutable document revision |
| `GET` | `/v1/audit/snapshots` | List snapshots from active backend and local `audit_out/*.json` |
| `GET` | `/v1/audit/receipt/:receipt_hash` | Look up a receipt and return its Merkle proof (never exposes `nullifier`) |
| `GET` | `/audit_out/:filename` | Read-only serving of allowlisted `snapshot-YYYY-MM-DD.*` files |
| `GET` | `/metrics` | Request status counters, ZKP check timings, and optional `audit_jobs` queue depth |

---

## Audit of Governance Records: Present vs. Missing

* **Laws / Charters / Rules:** Previously missing entirely (only ad-hoc JSONB keys in `proposals.diff_payload` with hardcoded UI fallbacks). This repository now includes a minimal **read-only** versioned documents/charters layer in `src/documents.rs` (`GET /v1/documents*`) with SHA-256 digests computed over exact UTF-8 `body` bytes. There are no mutation endpoints and no database backing yet.
* **Identity & Credentials:** Only an unimplemented trait stub (`IdentityProvider` in `src/identity/mod.rs`) exists. There are no citizen records, KYC flows, or credential issuers. Full identity/credential issuance is out of scope for this base experiment.
* **Proposals / Ballots / Snapshots:** Implemented in both `memory-demo` mode (`src/store.rs`) and optional PostgreSQL mode (`migrations/0001_init_civic_slate.sql`).

---

## Verification Commands

```bash
# Check compilation for all targets (lib, binaries, tests)
cargo check --all-targets

# Run unit tests (no PostgreSQL required)
cargo test --lib

# Run the full test suite (PostgreSQL integration tests are marked #[ignore])
cargo test
```

The snapshot verification unit/CLI tests use the committed fixture at `tests/fixtures/snapshot-2026-12-20.json`.

---

## Optional PostgreSQL & Audit Worker Flow

```bash
export DATABASE_URL="postgres://postgres:postgres@localhost/civic_slate"
export AUDIT_DATABASE_URL="$DATABASE_URL"

# 1. Apply schema (once for a fresh database)
psql "$DATABASE_URL" -f migrations/0001_init_civic_slate.sql

# 2. Start the API in PostgreSQL mode
cargo run -- --postgres
```

### Insert a proposal and submit a ballot / revote

```bash
PROPOSAL_ID=$(psql "$DATABASE_URL" -t -A -c "
  INSERT INTO proposals (title, summary_short, status, allow_revote, voting_start_at, voting_end_at)
  VALUES ('Sample proposal', 'Line 1', 'VOTING', TRUE, now() - interval '1 hour', now() + interval '1 day')
  RETURNING id;
")

IDEM_1=$(uuidgen)
NULLIFIER="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

# Initial vote (201 Created)
curl -i -X POST "http://127.0.0.1:8080/v1/proposals/${PROPOSAL_ID}/ballots" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: ${IDEM_1}" \
  -d "{\"nullifier\":\"${NULLIFIER}\",\"sequence_num\":1,\"choice\":\"YES\",\"zkp_proof_hex\":\"deadbeef\"}"

# Idempotent replay (200 OK, same receipt_hash)
curl -i -X POST "http://127.0.0.1:8080/v1/proposals/${PROPOSAL_ID}/ballots" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: ${IDEM_1}" \
  -d "{\"nullifier\":\"${NULLIFIER}\",\"sequence_num\":1,\"choice\":\"YES\",\"zkp_proof_hex\":\"deadbeef\"}"

# Revote (201 Created)
curl -i -X POST "http://127.0.0.1:8080/v1/proposals/${PROPOSAL_ID}/ballots" \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: $(uuidgen)" \
  -d "{\"nullifier\":\"${NULLIFIER}\",\"sequence_num\":2,\"choice\":\"NO\",\"zkp_proof_hex\":\"deadbeef\"}"
```

### Build and verify an AuditSnapshot

```bash
TODAY_UTC=$(date -u +%F)

psql "$DATABASE_URL" -c "
  INSERT INTO audit_jobs (snapshot_date, status)
  VALUES ('${TODAY_UTC}', 'PENDING')
  ON CONFLICT (snapshot_date) DO UPDATE SET status = 'PENDING', locked_by = NULL, locked_at = NULL;
"

cargo run --bin audit_worker
cargo run --bin audit_verify -- --snapshot "audit_out/snapshot-${TODAY_UTC}.json" --require-leaves
```

### Run ignored PostgreSQL integration tests

```bash
DATABASE_URL=postgres://postgres:postgres@localhost/civic_slate \
  cargo test --test ballots_migration --test load_and_chaos -- --include-ignored --nocapture
```
