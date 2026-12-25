# CivicSlate — Contributor & Agent Notes

This document summarizes the current state, invariants, and verification commands for contributors and coding agents working on `civic-slate`.

## Current State

- **Default startup:** `cargo run` launches in zero-setup `memory-demo` mode on `http://127.0.0.1:8080` with seeded proposals, demo ballots, one signed Merkle snapshot, and three read-only charters/documents.
- **Optional PostgreSQL mode:** set `DATABASE_URL` (or pass `--postgres`) to use PostgreSQL with the append-only `ballots` table and `audit_worker`.
- **Read-only documents layer:** `src/documents.rs` serves versioned text documents hashed with SHA-256 over the UTF-8 `body` bytes via `GET /v1/documents*`.
- **Identity & credentials:** intentionally out of scope for this base experiment (`src/identity/mod.rs` is an unimplemented trait placeholder).
- **ZKP verification:** `src/crypto/zkp.rs` is a format-check stub only.

## Invariants (Do Not Break)

1. **Canonical serialization and Merkle tree (`src/crypto/merkle.rs`):**
   - UTF-8 encoding with `0x00` leaf prefix and `0x01` internal node prefix.
   - Leaf hashes are sorted (`sort_unstable()`) before tree reduction.
   - Odd levels duplicate the last node (`duplicate_last`).
2. **Append-only `ballots`:**
   - Do not add `UPDATE` or `DELETE` statements against `ballots` in code or migrations.
3. **`SnapshotBundle` field compatibility:**
   - Keep `snapshot_date`, `ballot_count`, `signer_key_id`, `merkle_root_hex`, `prev_snapshot_hash_hex`, `signature_hex`, and `leaves` intact so `audit_verify --snapshot <file> --require-leaves` continues to work.
4. **No PII in logs or ballot storage:**
   - Do not log client IP addresses, `Authorization`, `Cookie`, `User-Agent`, `Idempotency-Key`, query strings, request bodies, or proof payloads.
   - Never return `nullifier` from public receipt verification endpoints.

## Working Rules

- Inspect actual code before proposing or claiming features.
- Keep dependencies minimal; reuse crates already in `Cargo.toml`.
- Keep documentation, comments, and UI copy direct and factual.

## Quick Verification Commands

```bash
# Check compilation for all binaries and tests
cargo check --all-targets

# Run unit tests (no PostgreSQL required)
cargo test --lib

# Run the zero-setup local demo server
cargo run

# Verify the committed snapshot test fixture
cargo run --bin audit_verify -- --snapshot tests/fixtures/snapshot-2026-12-20.json --require-leaves

# Run ignored PostgreSQL integration tests (requires running PostgreSQL)
DATABASE_URL=postgres://postgres:postgres@localhost/civic_slate \
  cargo test --test ballots_migration --test load_and_chaos -- --include-ignored --nocapture
```
