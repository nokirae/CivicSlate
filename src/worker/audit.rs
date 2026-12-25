use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use std::time::Duration;
use thiserror::Error;
use tracing::{error, info, warn};
use uuid::Uuid;
use ed25519_dalek::{Signer, SigningKey};

use crate::crypto::merkle::{snapshot_signing_payload, CanonicalBallotLeaf, MerkleTree};

pub const GENESIS_SNAPSHOT_HASH_HEX: &str =
"0000000000000000000000000000000000000000000000000000000000000000";

/// Ed25519 signer for `AuditSnapshot` bundles.
/// For any real deployment, load the signing key from an environment variable, vault, or HSM
/// instead of a hardcoded development seed.
pub struct Ed25519SnapshotSigner {
    key_id: String,
    signing_key: SigningKey,
}

impl Ed25519SnapshotSigner {
    pub fn from_seed_bytes(key_id: impl Into<String>, seed: &[u8; 32]) -> Self {
        Self {
            key_id: key_id.into(),
            signing_key: SigningKey::from_bytes(seed),
        }
    }

    pub fn from_hex_seed(key_id: impl Into<String>, seed_hex: &str) -> Result<Self, String> {
        let bytes = hex::decode(seed_hex.trim()).map_err(|e| format!("invalid hex seed: {e}"))?;
        let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "seed must be exactly 32 bytes".to_string())?;
        Ok(Self::from_seed_bytes(key_id, &seed))
    }

    pub fn verifying_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    pub fn sign_payload_sync(&self, payload: &[u8]) -> String {
        let sig = self.signing_key.sign(payload);
        hex::encode(sig.to_bytes())
    }
}

#[async_trait]
impl SnapshotSigner for Ed25519SnapshotSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    async fn sign_payload(&self, payload: &[u8]) -> Result<String, String> {
        let sig = self.signing_key.sign(payload);
        Ok(hex::encode(sig.to_bytes()))
    }
}

#[derive(Debug, Error)]
pub enum AuditWorkerError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("merkle build error: {0}")]
    Merkle(String),
    #[error("storage publish error: {0}")]
    Publish(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotBundle {
    pub snapshot_date: NaiveDate,
    pub prev_snapshot_hash_hex: String,
    pub merkle_root_hex: String,
    pub ballot_count: i64,
    pub bundle_sha256_hex: String,
    pub signer_key_id: String,
    pub signature_hex: String,
    pub leaves: Vec<String>,
    pub generated_at: DateTime<Utc>,
}

/// Publication target abstraction (local filesystem today; S3/MinIO is not implemented yet).
/// The snapshot row is written to PostgreSQL only after `publish_bundle` succeeds.
#[async_trait]
pub trait SnapshotPublisher: Send + Sync {
    async fn publish_bundle(&self, bundle: &SnapshotBundle) -> Result<(), String>;
}

/// Snapshot signing abstraction (local Ed25519 dev key today; HSM/KMS not implemented).
#[async_trait]
pub trait SnapshotSigner: Send + Sync {
    fn key_id(&self) -> &str;
    async fn sign_payload(&self, payload: &[u8]) -> Result<String, String>;
}

#[derive(Debug, Clone)]
pub struct AuditWorkerConfig {
    pub worker_id: String,
    pub poll_interval: Duration,
    pub stale_lock_after: Duration,
    pub max_attempts: i32,
}

impl Default for AuditWorkerConfig {
    fn default() -> Self {
        Self {
            worker_id: format!("audit-worker-{}", Uuid::new_v4()),
            poll_interval: Duration::from_secs(10),
            stale_lock_after: Duration::from_mins(15),
            max_attempts: 5,
        }
    }
}

#[derive(Debug, sqlx::FromRow)]
struct AuditJobRow {
    id: Uuid,
    snapshot_date: NaiveDate,
    attempts: i32,
}

#[derive(Debug, sqlx::FromRow)]
struct BallotSnapshotRow {
    proposal_id: Uuid,
    nullifier: String,
    sequence_num: i32,
    choice: String,
    amount_minor_units: i64,
    receipt_hash: String,
    submitted_at: DateTime<Utc>,
}

pub async fn run_audit_worker(
    db: PgPool,
    signer: std::sync::Arc<dyn SnapshotSigner>,
    publisher: std::sync::Arc<dyn SnapshotPublisher>,
    config: AuditWorkerConfig,
) {
    info!(worker_id = %config.worker_id, "Audit worker started");

    loop {
        if let Err(err) = reclaim_stale_jobs(&db, config.stale_lock_after).await {
            warn!(error = %err, "Failed to reclaim stale audit_jobs");
        }

        match claim_and_process_one(&db, signer.as_ref(), publisher.as_ref(), &config).await {
            Ok(true) => continue, // Check immediately for more queued jobs.
            Ok(false) => tokio::time::sleep(config.poll_interval).await,
            Err(err) => {
                error!(error = %err, "Audit job processing error");
                tokio::time::sleep(config.poll_interval).await;
            }
        }
    }
}

/// Reclaims stale `RUNNING` jobs whose `locked_at` expired back to `PENDING`,
/// provided attempts remain below `max_attempts`.
async fn reclaim_stale_jobs(db: &PgPool, stale_after: Duration) -> Result<u64, sqlx::Error> {
    let secs = stale_after.as_secs() as i64;
    let res = sqlx::query(
        "UPDATE audit_jobs
        SET status = 'PENDING',
        locked_by = NULL,
        locked_at = NULL,
        last_error = COALESCE(last_error, 'reclaimed stale RUNNING lock')
    WHERE status = 'RUNNING'
    AND locked_at IS NOT NULL
    AND locked_at < now() - make_interval(secs => $1)
    AND attempts < max_attempts",
    )
    .bind(secs)
    .execute(db)
    .await?;

    Ok(res.rows_affected())
}

async fn claim_and_process_one(
    db: &PgPool,
    signer: &dyn SnapshotSigner,
    publisher: &dyn SnapshotPublisher,
    config: &AuditWorkerConfig,
) -> Result<bool, AuditWorkerError> {
    // 1. Claim one job in a short transaction without blocking other workers.
    let mut claim_tx = db.begin().await?;
    let job: Option<AuditJobRow> = sqlx::query_as(
        "SELECT id, snapshot_date, attempts
        FROM audit_jobs
        WHERE status = 'PENDING'
    AND attempts < max_attempts
    ORDER BY snapshot_date ASC, created_at ASC
    FOR UPDATE SKIP LOCKED
    LIMIT 1",
    )
    .fetch_optional(&mut *claim_tx)
    .await?;

    let Some(job) = job else {
        claim_tx.rollback().await?;
        return Ok(false);
    };

    sqlx::query(
        "UPDATE audit_jobs
        SET status = 'RUNNING',
        attempts = attempts + 1,
        locked_by = $2,
        locked_at = now(),
                last_error = NULL
                WHERE id = $1",
    )
    .bind(job.id)
    .bind(&config.worker_id)
    .execute(&mut *claim_tx)
    .await?;
    claim_tx.commit().await?;

    // 2. Build the snapshot inside a REPEATABLE READ transaction.
    let outcome = build_snapshot_repeatable_read(db, &job, signer).await;

    let bundle = match outcome {
        Ok(b) => b,
        Err(err) => {
            mark_job_failed(db, job.id, job.attempts + 1, config.max_attempts, &err.to_string()).await?;
            return Err(err);
        }
    };

    // 3. Publish the bundle before recording PUBLISHED in the database.
    if let Err(pub_err) = publisher.publish_bundle(&bundle).await {
        let msg = format!("publish failed: {pub_err}");
        mark_job_failed(db, job.id, job.attempts + 1, config.max_attempts, &msg).await?;
        return Err(AuditWorkerError::Publish(pub_err));
    }

    // 4. Record the signed snapshot and mark the job completed.
    finalize_snapshot(db, job.id, &bundle).await?;
    info!(
        job_id = %job.id,
        snapshot_date = %bundle.snapshot_date,
        merkle_root = %bundle.merkle_root_hex,
        ballot_count = bundle.ballot_count,
        "AuditSnapshot published"
    );

    Ok(true)
}

async fn build_snapshot_repeatable_read(
    db: &PgPool,
    job: &AuditJobRow,
    signer: &dyn SnapshotSigner,
) -> Result<SnapshotBundle, AuditWorkerError> {
    let mut tx: Transaction<'_, Postgres> = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
    .execute(&mut *tx)
    .await?;

    // Read the previous published snapshot root to continue the hash chain.
    let prev_snapshot_hash_hex: String = sqlx::query_scalar(
        "SELECT merkle_root_hex
        FROM audit_snapshots
        WHERE snapshot_date < $1
        ORDER BY snapshot_date DESC
        LIMIT 1",
    )
    .bind(job.snapshot_date)
    .fetch_optional(&mut *tx)
    .await?
    .unwrap_or_else(|| GENESIS_SNAPSHOT_HASH_HEX.to_string());

    // Collect ballots for the UTC date in deterministic order.
    let rows: Vec<BallotSnapshotRow> = sqlx::query_as(
        "SELECT proposal_id, nullifier, sequence_num, choice, amount_minor_units, receipt_hash, submitted_at
        FROM ballots
        WHERE (submitted_at AT TIME ZONE 'UTC')::date = $1
        ORDER BY proposal_id ASC, nullifier ASC, sequence_num ASC",
    )
    .bind(job.snapshot_date)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;

    let leaves: Vec<CanonicalBallotLeaf> = rows
    .iter()
    .map(|r| CanonicalBallotLeaf {
        proposal_id: r.proposal_id,
         nullifier: r.nullifier.clone(),
         sequence_num: r.sequence_num,
         choice: r.choice.clone(),
         amount_minor_units: r.amount_minor_units,
         receipt_hash_hex: r.receipt_hash.clone(),
         submitted_at_unix: r.submitted_at.timestamp(),
    })
    .collect();

    let merkle_root_hex = if leaves.is_empty() {
        // Empty days still produce a deterministic root so the hash chain remains intact.
        empty_day_root_hex(job.snapshot_date, &prev_snapshot_hash_hex)
    } else {
        MerkleTree::from_ballots(&leaves)
        .map_err(|e| AuditWorkerError::Merkle(e.to_string()))?
        .root_hex()
    };

    let date_str = job.snapshot_date.format("%Y-%m-%d").to_string();
    let signing_payload = snapshot_signing_payload(&date_str, &prev_snapshot_hash_hex, &merkle_root_hex);
    let signature_hex = signer
    .sign_payload(&signing_payload)
    .await
    .map_err(AuditWorkerError::Publish)?;

    let bundle_sha256_hex = compute_bundle_sha256(
        &date_str,
        &prev_snapshot_hash_hex,
        &merkle_root_hex,
        rows.len() as i64,
                                                  signer.key_id(),
                                                  &signature_hex,
    );

    Ok(SnapshotBundle {
        snapshot_date: job.snapshot_date,
       prev_snapshot_hash_hex,
       merkle_root_hex,
       ballot_count: rows.len() as i64,
       bundle_sha256_hex,
       signer_key_id: signer.key_id().to_string(),
       signature_hex,
       leaves: leaves.iter().map(|l| l.leaf_hash_hex()).collect(),
       generated_at: Utc::now(),
    })
}

fn empty_day_root_hex(snapshot_date: NaiveDate, prev_hash_hex: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"empty-snapshot|v1|");
    hasher.update(snapshot_date.format("%Y-%m-%d").to_string().as_bytes());
    hasher.update(b"|");
    hasher.update(prev_hash_hex.as_bytes());
    hex::encode(hasher.finalize())
}

fn compute_bundle_sha256(
    date_str: &str,
    prev_hash_hex: &str,
    root_hex: &str,
    ballot_count: i64,
    signer_key_id: &str,
    signature_hex: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(
        format!("{date_str}|{prev_hash_hex}|{root_hex}|{ballot_count}|{signer_key_id}|{signature_hex}")
            .as_bytes(),
    );
    hex::encode(hasher.finalize())
}

async fn finalize_snapshot(db: &PgPool, job_id: Uuid, bundle: &SnapshotBundle) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;

    sqlx::query(
        "INSERT INTO audit_snapshots
        (snapshot_date, prev_snapshot_hash_hex, merkle_root_hex, ballot_count, bundle_sha256_hex, signer_key_id, signature_hex, status, published_at)
    VALUES ($1, $2, $3, $4, $5, $6, $7, 'PUBLISHED', now())
    ON CONFLICT (snapshot_date) DO UPDATE
    SET prev_snapshot_hash_hex = EXCLUDED.prev_snapshot_hash_hex,
    merkle_root_hex = EXCLUDED.merkle_root_hex,
    ballot_count = EXCLUDED.ballot_count,
    bundle_sha256_hex = EXCLUDED.bundle_sha256_hex,
    signer_key_id = EXCLUDED.signer_key_id,
    signature_hex = EXCLUDED.signature_hex,
    status = 'PUBLISHED',
    published_at = now()",
    )
    .bind(bundle.snapshot_date)
    .bind(&bundle.prev_snapshot_hash_hex)
    .bind(&bundle.merkle_root_hex)
    .bind(bundle.ballot_count)
    .bind(&bundle.bundle_sha256_hex)
    .bind(&bundle.signer_key_id)
    .bind(&bundle.signature_hex)
    .execute(&mut *tx)
    .await?;

    sqlx::query(
        "UPDATE audit_jobs
        SET status = 'COMPLETED',
        locked_by = NULL,
        locked_at = NULL,
        completed_at = now(),
                last_error = NULL
                WHERE id = $1",
    )
    .bind(job_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

async fn mark_job_failed(
    db: &PgPool,
    job_id: Uuid,
    attempts_done: i32,
    max_attempts: i32,
    err_msg: &str,
) -> Result<(), sqlx::Error> {
    let next_status = if attempts_done >= max_attempts {
        "FAILED"
    } else {
        "PENDING"
    };

    sqlx::query(
        "UPDATE audit_jobs
        SET status = $2,
        locked_by = NULL,
        locked_at = NULL,
        last_error = $3
        WHERE id = $1",
    )
    .bind(job_id)
    .bind(next_status)
    .bind(err_msg)
    .execute(db)
    .await?;

    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    #[test]
    fn verify_snapshot_bundle_ed25519_signature() {
        const EXPECTED_PUBKEY_HEX: &str =
            "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";

        let seed = [7u8; 32];
        let signer = Ed25519SnapshotSigner::from_seed_bytes("pilot-ed25519-1", &seed);
        assert_eq!(signer.verifying_key_hex(), EXPECTED_PUBKEY_HEX);

        let raw = include_str!("../../tests/fixtures/snapshot-2026-12-20.json");
        let v: serde_json::Value = serde_json::from_str(raw).expect("valid JSON");

        let snapshot_date = v["snapshot_date"].as_str().expect("snapshot_date string");
        let prev_hash = v["prev_snapshot_hash_hex"]
            .as_str()
            .expect("prev_snapshot_hash_hex string");
        let merkle_root_hex = v["merkle_root_hex"]
            .as_str()
            .expect("merkle_root_hex string");
        let signature_hex = v["signature_hex"]
            .as_str()
            .expect("signature_hex string");

        let pub_bytes = hex::decode(EXPECTED_PUBKEY_HEX).expect("valid pubkey hex");
        let pub_arr: [u8; 32] = pub_bytes.try_into().expect("32-byte pubkey");
        let verifying_key = VerifyingKey::from_bytes(&pub_arr).expect("valid Ed25519 key");

        let sig_bytes = hex::decode(signature_hex.trim()).expect("valid sig hex");
        let sig_arr: [u8; 64] = sig_bytes.try_into().expect("64-byte signature");
        let signature = Signature::from_bytes(&sig_arr);

        let payload = crate::crypto::merkle::snapshot_signing_payload(
            snapshot_date,
            prev_hash,
            merkle_root_hex,
        );
        verifying_key
            .verify(&payload, &signature)
            .expect("Ed25519 signature must match bundle");

        let tampered_payload = crate::crypto::merkle::snapshot_signing_payload(
            snapshot_date,
            prev_hash,
            "0000000000000000000000000000000000000000000000000000000000000000",
        );
        assert!(verifying_key.verify(&tampered_payload, &signature).is_err());
    }
}
