-- CivicSlate: Initial Schema Migration
-- PostgreSQL 15+

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------------------------------------------------------------------------
-- 1. proposals (initiatives and voting windows)
-- ---------------------------------------------------------------------------
CREATE TABLE proposals (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    title           TEXT NOT NULL,
    summary_short   TEXT NOT NULL,
    diff_payload    JSONB NOT NULL DEFAULT '{}'::jsonb,
    status          TEXT NOT NULL CHECK (status IN ('DRAFT', 'DEBATING', 'VOTING', 'TALLIED')),
    allow_revote    BOOLEAN NOT NULL DEFAULT TRUE,
    voting_start_at TIMESTAMPTZ,
    voting_end_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT chk_proposals_voting_window CHECK (
        voting_start_at IS NULL
        OR voting_end_at IS NULL
        OR voting_end_at > voting_start_at
    )
);

CREATE INDEX idx_proposals_status ON proposals (status);
CREATE INDEX idx_proposals_voting_window ON proposals (voting_start_at, voting_end_at)
    WHERE status = 'VOTING';

-- ---------------------------------------------------------------------------
-- 2. ballots (append-only ballot ledger without PII)
-- ---------------------------------------------------------------------------
CREATE TABLE ballots (
    id              BIGSERIAL PRIMARY KEY,
    proposal_id     UUID NOT NULL REFERENCES proposals (id) ON DELETE RESTRICT,
    nullifier       TEXT NOT NULL,
    sequence_num    INT NOT NULL CHECK (sequence_num >= 1),
    choice          TEXT NOT NULL,
    amount_minor_units  BIGINT NOT NULL DEFAULT 0 CHECK (amount_minor_units >= 0),
    receipt_hash    TEXT NOT NULL UNIQUE,
    submitted_at    TIMESTAMPTZ NOT NULL DEFAULT now(),

    -- Prevent duplicate revote sequence numbers per (proposal_id, nullifier).
    CONSTRAINT uq_ballots_proposal_nullifier_seq
        UNIQUE (proposal_id, nullifier, sequence_num)
);

-- Supports MAX(sequence_num) lookups and deterministic tallying.
CREATE INDEX idx_ballots_lookup_latest
    ON ballots (proposal_id, nullifier, sequence_num DESC);

-- Supports daily UTC snapshot queries in audit_jobs.
CREATE INDEX idx_ballots_submitted_date_utc
    ON ballots (((submitted_at AT TIME ZONE 'UTC')::date), proposal_id, nullifier, sequence_num);

-- Trigger forbidding UPDATE and DELETE on ballots.
CREATE OR REPLACE FUNCTION prevent_ballots_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Table ballots is append-only: % is forbidden', TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_ballots_immutable
    BEFORE UPDATE OR DELETE ON ballots
    FOR EACH ROW
    EXECUTE FUNCTION prevent_ballots_mutation();

-- ---------------------------------------------------------------------------
-- 3. ballot_idempotency_keys (idempotency for POST /v1/proposals/{id}/ballots)
-- ---------------------------------------------------------------------------
CREATE TABLE ballot_idempotency_keys (
    proposal_id         UUID NOT NULL,
    nullifier           TEXT NOT NULL,
    idempotency_key     UUID NOT NULL,
    payload_hash_hex    TEXT NOT NULL,
    http_status         INT NOT NULL,
    response_body       JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at          TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (proposal_id, nullifier, idempotency_key)
);

CREATE INDEX idx_ballot_idempotency_expires
    ON ballot_idempotency_keys (expires_at);

-- ---------------------------------------------------------------------------
-- 4. audit_jobs (background snapshot queue using FOR UPDATE SKIP LOCKED)
-- ---------------------------------------------------------------------------
CREATE TABLE audit_jobs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    snapshot_date   DATE NOT NULL UNIQUE,
    status          TEXT NOT NULL DEFAULT 'PENDING'
                    CHECK (status IN ('PENDING', 'RUNNING', 'COMPLETED', 'FAILED')),
    attempts        INT NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    max_attempts    INT NOT NULL DEFAULT 5 CHECK (max_attempts >= 1),
    locked_by       TEXT,
    locked_at       TIMESTAMPTZ,
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at    TIMESTAMPTZ
);

CREATE INDEX idx_audit_jobs_queue
    ON audit_jobs (status, snapshot_date ASC, created_at ASC)
    WHERE status IN ('PENDING', 'RUNNING');

-- ---------------------------------------------------------------------------
-- 5. audit_snapshots (chained, signed daily Merkle roots)
-- ---------------------------------------------------------------------------
CREATE TABLE audit_snapshots (
    snapshot_date           DATE PRIMARY KEY,
    prev_snapshot_hash_hex  TEXT NOT NULL,
    merkle_root_hex         TEXT NOT NULL,
    ballot_count            BIGINT NOT NULL CHECK (ballot_count >= 0),
    bundle_sha256_hex       TEXT NOT NULL,
    signer_key_id           TEXT NOT NULL,
    signature_hex           TEXT NOT NULL,
    status                  TEXT NOT NULL DEFAULT 'PUBLISHED'
                            CHECK (status IN ('PUBLISHED', 'REVOKED')),
    published_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_snapshots_chain
    ON audit_snapshots (snapshot_date DESC);

-- ---------------------------------------------------------------------------
-- Helper view: latest ballot per (proposal_id, nullifier) within voting_end_at
-- ---------------------------------------------------------------------------
CREATE OR REPLACE VIEW effective_ballots AS
SELECT DISTINCT ON (b.proposal_id, b.nullifier)
    b.proposal_id,
    b.nullifier,
    b.sequence_num,
    b.choice,
    b.amount_minor_units,
    b.receipt_hash,
    b.submitted_at
FROM ballots b
JOIN proposals p ON p.id = b.proposal_id
WHERE p.voting_end_at IS NULL
   OR b.submitted_at <= p.voting_end_at
ORDER BY b.proposal_id, b.nullifier, b.sequence_num DESC;
