use crate::{
    crypto::merkle::{CanonicalBallotLeaf, MerkleTree},
    error::ApiError,
    state::AppState,
    store::{AppBackend, ClientMerkleProof, PublicProposal},
};
use axum::{
    extract::{Path, State},
    http::{header::CONTENT_TYPE, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use uuid::Uuid;

const INDEX_HTML: &str = include_str!("../../static/index.html");
const AUDIT_OUT_DIR: &str = "audit_out";

#[derive(Debug, Clone, Serialize)]
pub struct AuditSnapshotArtifacts {
    pub json_url: Option<String>,
    pub txt_url: Option<String>,
    pub card_url: Option<String>,
    pub qr_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublicAuditSnapshot {
    pub snapshot_date: NaiveDate,
    pub prev_snapshot_hash_hex: String,
    pub merkle_root_hex: String,
    pub ballot_count: i64,
    pub bundle_sha256_hex: String,
    pub signer_key_id: String,
    pub signature_hex: String,
    pub status: String,
    pub source: &'static str,
    pub artifacts: AuditSnapshotArtifacts,
}

#[derive(Debug, sqlx::FromRow)]
struct AuditSnapshotRow {
    snapshot_date: NaiveDate,
    prev_snapshot_hash_hex: String,
    merkle_root_hex: String,
    ballot_count: i64,
    bundle_sha256_hex: String,
    signer_key_id: String,
    signature_hex: String,
    status: String,
}

#[derive(Debug, Deserialize)]
struct AuditSnapshotFile {
    snapshot_date: NaiveDate,
    prev_snapshot_hash_hex: String,
    merkle_root_hex: String,
    ballot_count: i64,
    bundle_sha256_hex: String,
    signer_key_id: String,
    signature_hex: String,
}

#[derive(Debug, sqlx::FromRow)]
struct BallotLeafRow {
    proposal_id: Uuid,
    nullifier: String,
    sequence_num: i32,
    choice: String,
    amount_minor_units: i64,
    receipt_hash: String,
    submitted_at: DateTime<Utc>,
}

/// Public receipt lookup response. Never includes `nullifier` or deanonymizing metadata.
#[derive(Debug, Clone, Serialize)]
pub struct ReceiptVerificationResponse {
    pub found: bool,
    pub receipt_hash: String,
    pub proposal_id: Option<Uuid>,
    pub sequence_num: Option<i32>,
    pub choice: Option<String>,
    pub amount_minor_units: Option<i64>,
    pub submitted_at: Option<DateTime<Utc>>,
    pub snapshot_date: Option<NaiveDate>,
    pub snapshot_status: Option<String>,
    pub merkle_root_hex: Option<String>,
    pub signer_key_id: Option<String>,
    pub proof: Option<ClientMerkleProof>,
    pub note: String,
}

/// Single-page local web interface (`GET /`).
pub async fn index() -> impl IntoResponse {
    (
        StatusCode::OK,
        [(CONTENT_TYPE, "text/html; charset=utf-8")],
        INDEX_HTML,
    )
}

/// Public proposal list (no PII). Reads from `MemoryStore` in demo mode or `audit_db` in PostgreSQL mode.
pub async fn list_proposals(
    State(state): State<AppState>,
) -> Result<Json<Vec<PublicProposal>>, ApiError> {
    let rows = match &state.backend {
        AppBackend::Memory(mem) => mem.list_proposals(),
        AppBackend::Postgres { audit_db, .. } => {
            sqlx::query_as::<_, PublicProposal>(
                "SELECT id, title, summary_short, diff_payload, status, allow_revote,
                        voting_start_at, voting_end_at, created_at, updated_at
                 FROM proposals
                 ORDER BY
                     CASE WHEN status = 'VOTING' THEN 0 ELSE 1 END,
                     voting_end_at ASC NULLS LAST,
                     created_at DESC
                 LIMIT 50",
            )
            .fetch_all(audit_db)
            .await?
        }
    };

    Ok(Json(rows))
}

fn valid_audit_artifact_name(name: &str) -> Option<&'static str> {
    if name.len() < 20 || name.contains('/') || name.contains('\\') || name.contains("..") {
        return None;
    }
    let rest = name.strip_prefix("snapshot-")?;
    let (date_part, content_type) = if let Some(d) = rest.strip_suffix(".json") {
        (d, "application/json; charset=utf-8")
    } else if let Some(d) = rest.strip_suffix(".qr.txt") {
        (d, "text/plain; charset=utf-8")
    } else if let Some(d) = rest.strip_suffix(".txt") {
        (d, "text/plain; charset=utf-8")
    } else if let Some(d) = rest.strip_suffix("-card.html") {
        (d, "text/html; charset=utf-8")
    } else if let Some(d) = rest.strip_suffix("-qr.png") {
        (d, "image/png")
    } else {
        return None;
    };

    if date_part.len() == 10 && NaiveDate::parse_from_str(date_part, "%Y-%m-%d").is_ok() {
        Some(content_type)
    } else {
        None
    }
}

fn collect_artifacts_for_date(date: NaiveDate) -> AuditSnapshotArtifacts {
    let d = date.format("%Y-%m-%d");
    let check = |suffix: &str| {
        let fname = format!("snapshot-{d}{suffix}");
        let path = PathBuf::from(AUDIT_OUT_DIR).join(&fname);
        if path.is_file() {
            Some(format!("/audit_out/{fname}"))
        } else {
            None
        }
    };
    AuditSnapshotArtifacts {
        json_url: check(".json"),
        txt_url: check(".txt"),
        card_url: check("-card.html"),
        qr_url: check("-qr.png"),
    }
}

/// Safe read-only serving of allowlisted snapshot artifacts (`snapshot-YYYY-MM-DD.*`) from `audit_out/`.
pub async fn get_audit_artifact(Path(filename): Path<String>) -> Response {
    let Some(content_type) = valid_audit_artifact_name(&filename) else {
        return (StatusCode::NOT_FOUND, "Not found").into_response();
    };
    let path = PathBuf::from(AUDIT_OUT_DIR).join(&filename);
    match tokio::fs::read(&path).await {
        Ok(bytes) => (StatusCode::OK, [(CONTENT_TYPE, content_type)], bytes).into_response(),
        Err(_) => (StatusCode::NOT_FOUND, "Not found").into_response(),
    }
}

/// List available `AuditSnapshot` records from the active backend and/or local `audit_out/` files.
pub async fn list_audit_snapshots(State(state): State<AppState>) -> Json<Vec<PublicAuditSnapshot>> {
    let mut by_date: BTreeMap<NaiveDate, PublicAuditSnapshot> = BTreeMap::new();

    match &state.backend {
        AppBackend::Memory(mem) => {
            for s in mem.list_snapshots() {
                by_date.insert(
                    s.snapshot_date,
                    PublicAuditSnapshot {
                        artifacts: collect_artifacts_for_date(s.snapshot_date),
                        snapshot_date: s.snapshot_date,
                        prev_snapshot_hash_hex: s.prev_snapshot_hash_hex,
                        merkle_root_hex: s.merkle_root_hex,
                        ballot_count: s.ballot_count,
                        bundle_sha256_hex: s.bundle_sha256_hex,
                        signer_key_id: s.signer_key_id,
                        signature_hex: s.signature_hex,
                        status: s.status,
                        source: "memory-demo",
                    },
                );
            }
        }
        AppBackend::Postgres { audit_db, .. } => {
            if let Ok(rows) = sqlx::query_as::<_, AuditSnapshotRow>(
                "SELECT snapshot_date, prev_snapshot_hash_hex, merkle_root_hex, ballot_count,
                        bundle_sha256_hex, signer_key_id, signature_hex, status
                 FROM audit_snapshots
                 ORDER BY snapshot_date DESC
                 LIMIT 30",
            )
            .fetch_all(audit_db)
            .await
            {
                for r in rows {
                    by_date.insert(
                        r.snapshot_date,
                        PublicAuditSnapshot {
                            artifacts: collect_artifacts_for_date(r.snapshot_date),
                            snapshot_date: r.snapshot_date,
                            prev_snapshot_hash_hex: r.prev_snapshot_hash_hex,
                            merkle_root_hex: r.merkle_root_hex,
                            ballot_count: r.ballot_count,
                            bundle_sha256_hex: r.bundle_sha256_hex,
                            signer_key_id: r.signer_key_id,
                            signature_hex: r.signature_hex,
                            status: r.status,
                            source: "database",
                        },
                    );
                }
            }
        }
    }

    // Supplement with local JSON snapshot files from audit_out/ if not already present.
    if let Ok(entries) = std::fs::read_dir(AUDIT_OUT_DIR) {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if valid_audit_artifact_name(&fname) != Some("application/json; charset=utf-8") {
                continue;
            }
            let Ok(raw) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            let Ok(file) = serde_json::from_str::<AuditSnapshotFile>(&raw) else {
                continue;
            };
            by_date
                .entry(file.snapshot_date)
                .or_insert_with(|| PublicAuditSnapshot {
                    artifacts: collect_artifacts_for_date(file.snapshot_date),
                    snapshot_date: file.snapshot_date,
                    prev_snapshot_hash_hex: file.prev_snapshot_hash_hex,
                    merkle_root_hex: file.merkle_root_hex,
                    ballot_count: file.ballot_count,
                    bundle_sha256_hex: file.bundle_sha256_hex,
                    signer_key_id: file.signer_key_id,
                    signature_hex: file.signature_hex,
                    status: "PUBLISHED_FILE".to_string(),
                    source: "audit_out",
                });
        }
    }

    let list: Vec<PublicAuditSnapshot> = by_date.into_values().rev().collect();
    Json(list)
}

/// Read-only verification of a `receipt_hash` against ballots and the daily `AuditSnapshot`.
/// Returns a Merkle proof for local browser verification (never returns `nullifier`).
pub async fn verify_receipt(
    State(state): State<AppState>,
    Path(receipt_hash): Path<String>,
) -> Result<Json<ReceiptVerificationResponse>, ApiError> {
    let clean = receipt_hash.trim().to_ascii_lowercase();
    if clean.is_empty()
        || clean.len() > 128
        || !clean
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ApiError::InvalidPayload);
    }

    match &state.backend {
        AppBackend::Memory(mem) => {
            let Some((target, snap_opt)) = mem.find_ballot_and_proof(&clean) else {
                return Ok(Json(ReceiptVerificationResponse {
                    found: false,
                    receipt_hash: clean,
                    proposal_id: None,
                    sequence_num: None,
                    choice: None,
                    amount_minor_units: None,
                    submitted_at: None,
                    snapshot_date: None,
                    snapshot_status: None,
                    merkle_root_hex: None,
                    signer_key_id: None,
                    proof: None,
                    note: "Receipt not found in the in-memory demo store.".to_string(),
                }));
            };

            let snapshot_date = target.submitted_at.date_naive();
            let (snapshot_status, merkle_root_hex, signer_key_id, proof, note) = match snap_opt {
                Some((snap, computed_proof)) => {
                    let note = if computed_proof.is_some() {
                        "Merkle proof generated from the seeded demo snapshot. The browser verifies the path locally."
                            .to_string()
                    } else {
                        "Snapshot found, but Merkle proof generation failed.".to_string()
                    };
                    (
                        Some(snap.status),
                        Some(snap.merkle_root_hex),
                        Some(snap.signer_key_id),
                        computed_proof,
                        note,
                    )
                }
                None => (
                    Some("PENDING_SNAPSHOT".to_string()),
                    None,
                    None,
                    None,
                    "Ballot found in memory. New demo ballots are not automatically snapshotted; use PostgreSQL + audit_worker to build new snapshots."
                        .to_string(),
                ),
            };

            Ok(Json(ReceiptVerificationResponse {
                found: true,
                receipt_hash: target.receipt_hash,
                proposal_id: Some(target.proposal_id),
                sequence_num: Some(target.sequence_num),
                choice: Some(target.choice),
                amount_minor_units: Some(target.amount_minor_units),
                submitted_at: Some(target.submitted_at),
                snapshot_date: Some(snapshot_date),
                snapshot_status,
                merkle_root_hex,
                signer_key_id,
                proof,
                note,
            }))
        }
        AppBackend::Postgres { audit_db, .. } => {
            let found: Option<BallotLeafRow> = sqlx::query_as(
                "SELECT proposal_id, nullifier, sequence_num, choice, amount_minor_units, receipt_hash, submitted_at
                 FROM ballots
                 WHERE receipt_hash = $1
                 LIMIT 1",
            )
            .bind(&clean)
            .fetch_optional(audit_db)
            .await?;

            let Some(target) = found else {
                return Ok(Json(ReceiptVerificationResponse {
                    found: false,
                    receipt_hash: clean,
                    proposal_id: None,
                    sequence_num: None,
                    choice: None,
                    amount_minor_units: None,
                    submitted_at: None,
                    snapshot_date: None,
                    snapshot_status: None,
                    merkle_root_hex: None,
                    signer_key_id: None,
                    proof: None,
                    note: "Receipt not found in the ballot database.".to_string(),
                }));
            };

            let snapshot_date = target.submitted_at.date_naive();
            let snap: Option<(String, String, String, String)> = sqlx::query_as(
                "SELECT prev_snapshot_hash_hex, merkle_root_hex, signer_key_id, signature_hex
                 FROM audit_snapshots
                 WHERE snapshot_date = $1
                 LIMIT 1",
            )
            .bind(snapshot_date)
            .fetch_optional(audit_db)
            .await?;

            let (snapshot_status, merkle_root_hex, signer_key_id, proof, note) = match snap {
                Some((prev_hash, root_hex, key_id, sig_hex)) => {
                    let day_rows: Vec<BallotLeafRow> = sqlx::query_as(
                        "SELECT proposal_id, nullifier, sequence_num, choice, amount_minor_units, receipt_hash, submitted_at
                         FROM ballots
                         WHERE (submitted_at AT TIME ZONE 'UTC')::date = $1
                         ORDER BY proposal_id ASC, nullifier ASC, sequence_num ASC",
                    )
                    .bind(snapshot_date)
                    .fetch_all(audit_db)
                    .await?;

                    let leaves: Vec<CanonicalBallotLeaf> = day_rows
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

                    let target_leaf = CanonicalBallotLeaf {
                        proposal_id: target.proposal_id,
                        nullifier: target.nullifier.clone(),
                        sequence_num: target.sequence_num,
                        choice: target.choice.clone(),
                        amount_minor_units: target.amount_minor_units,
                        receipt_hash_hex: target.receipt_hash.clone(),
                        submitted_at_unix: target.submitted_at.timestamp(),
                    };

                    let computed_proof = MerkleTree::from_ballots(&leaves).ok().and_then(|tree| {
                        tree.generate_proof(
                            &target_leaf.leaf_hash_hex(),
                            snapshot_date.format("%Y-%m-%d").to_string(),
                            prev_hash,
                            key_id.clone(),
                            sig_hex,
                        )
                        .ok()
                        .map(|p| ClientMerkleProof {
                            version: p.version,
                            leaf_hash_hex: p.leaf_hash_hex,
                            siblings: p.siblings,
                            merkle_root_hex: p.merkle_root_hex,
                        })
                    });

                    let note = if computed_proof.is_some() {
                        "Merkle proof generated. The browser verifies the path to the snapshot root locally."
                            .to_string()
                    } else {
                        "Snapshot found, but Merkle proof generation failed.".to_string()
                    };
                    (
                        Some("PUBLISHED".to_string()),
                        Some(root_hex),
                        Some(key_id),
                        computed_proof,
                        note,
                    )
                }
                None => (
                    Some("PENDING_SNAPSHOT".to_string()),
                    None,
                    None,
                    None,
                    "Ballot found in the database; waiting for the daily AuditSnapshot for this date."
                        .to_string(),
                ),
            };

            Ok(Json(ReceiptVerificationResponse {
                found: true,
                receipt_hash: target.receipt_hash,
                proposal_id: Some(target.proposal_id),
                sequence_num: Some(target.sequence_num),
                choice: Some(target.choice),
                amount_minor_units: Some(target.amount_minor_units),
                submitted_at: Some(target.submitted_at),
                snapshot_date: Some(snapshot_date),
                snapshot_status,
                merkle_root_hex,
                signer_key_id,
                proof,
                note,
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn index_serves_offline_html_without_external_assets() {
        let resp = index().await.into_response();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/html; charset=utf-8")
        );

        let body = axum::body::to_bytes(resp.into_body(), 512 * 1024)
            .await
            .expect("read html");
        let html = String::from_utf8(body.to_vec()).expect("utf-8 html");

        assert!(html.contains("CivicSlate"));
        assert!(html.contains("ZKP stub"));
        assert!(html.contains("Idempotency-Key"));
        assert!(html.contains("localStorage"));
        assert!(html.contains("crypto.subtle.digest"));
        assert!(!html.contains("https://"), "must not reference external URLs");
        assert!(!html.contains("http://"), "must not reference external URLs");
    }

    #[test]
    fn audit_artifact_allowlist_blocks_traversal_and_unknown_files() {
        assert_eq!(
            valid_audit_artifact_name("snapshot-2026-12-20.json"),
            Some("application/json; charset=utf-8")
        );
        assert_eq!(
            valid_audit_artifact_name("snapshot-2026-12-20-qr.png"),
            Some("image/png")
        );
        assert_eq!(
            valid_audit_artifact_name("snapshot-2026-12-20-card.html"),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(
            valid_audit_artifact_name("snapshot-2026-12-20.txt"),
            Some("text/plain; charset=utf-8")
        );
        assert!(valid_audit_artifact_name("../Cargo.toml").is_none());
        assert!(valid_audit_artifact_name("snapshot-2026-12-20.json.bak").is_none());
        assert!(valid_audit_artifact_name("snapshot-invalid.json").is_none());
        assert!(valid_audit_artifact_name("snapshot-2026-12-20/../../etc/passwd").is_none());
    }
}
