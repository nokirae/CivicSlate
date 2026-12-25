use crate::{
    crypto::merkle::{snapshot_signing_payload, CanonicalBallotLeaf, MerkleTree, ProofStep},
    error::ApiError,
    worker::audit::{Ed25519SnapshotSigner, SnapshotSigner, GENESIS_SNAPSHOT_HASH_HEX},
};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

/// Storage backend selected at startup.
///
/// Defaults to `Memory` when `DATABASE_URL` is unset so the project can be run
/// locally in one command without provisioning PostgreSQL or Docker.
#[derive(Clone)]
pub enum AppBackend {
    Memory(Arc<MemoryStore>),
    Postgres { db: PgPool, audit_db: PgPool },
}

impl AppBackend {
    pub fn mode_name(&self) -> &'static str {
        match self {
            AppBackend::Memory(_) => "memory-demo",
            AppBackend::Postgres { .. } => "postgres",
        }
    }
}

#[derive(Debug, Clone, Serialize, sqlx::FromRow)]
pub struct PublicProposal {
    pub id: Uuid,
    pub title: String,
    pub summary_short: String,
    pub diff_payload: serde_json::Value,
    pub status: String,
    pub allow_revote: bool,
    pub voting_start_at: Option<DateTime<Utc>>,
    pub voting_end_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct StoredBallot {
    pub proposal_id: Uuid,
    pub nullifier: String,
    pub sequence_num: i32,
    pub choice: String,
    pub amount_minor_units: i64,
    pub receipt_hash: String,
    pub submitted_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct StoredSnapshot {
    pub snapshot_date: NaiveDate,
    pub prev_snapshot_hash_hex: String,
    pub merkle_root_hex: String,
    pub ballot_count: i64,
    pub bundle_sha256_hex: String,
    pub signer_key_id: String,
    pub signature_hex: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredBallotResponse {
    pub receipt_hash: String,
    pub sequence_num: i32,
    pub submitted_at: String,
}

#[derive(Debug, Clone)]
struct IdempotencyEntry {
    payload_hash_hex: String,
    response: StoredBallotResponse,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClientMerkleProof {
    pub version: String,
    pub leaf_hash_hex: String,
    pub siblings: Vec<ProofStep>,
    pub merkle_root_hex: String,
}

struct MemoryData {
    proposals: Vec<PublicProposal>,
    ballots: Vec<StoredBallot>,
    idempotency_keys: HashMap<(Uuid, String, Uuid), IdempotencyEntry>,
    audit_snapshots: Vec<StoredSnapshot>,
}

/// Ephemeral in-memory store used for zero-setup local runs.
///
/// Follows the same proposal window, revote, idempotency, and append-only ballot
/// rules as the PostgreSQL backend, but data resets when the process exits.
pub struct MemoryStore {
    data: Mutex<MemoryData>,
    sample_receipt_hash: String,
}

pub fn ballot_receipt_hash_hex(
    proposal_id: Uuid,
    nullifier: &str,
    sequence_num: i32,
    choice: &str,
    submitted_at_unix: i64,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(
        format!("v1|{proposal_id}|{nullifier}|{sequence_num}|{choice}|{submitted_at_unix}")
            .as_bytes(),
    );
    hex::encode(hasher.finalize())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

impl MemoryStore {
    pub fn with_demo_data() -> Self {
        let now = Utc::now();
        let snapshot_time = now - Duration::days(1);
        let snapshot_date = snapshot_time.date_naive();

        let p1_id = Uuid::parse_str("11111111-1111-4111-8111-111111111101").unwrap();
        let p2_id = Uuid::parse_str("11111111-1111-4111-8111-111111111102").unwrap();
        let p3_id = Uuid::parse_str("11111111-1111-4111-8111-111111111103").unwrap();

        let proposals = vec![
            PublicProposal {
                id: p1_id,
                title: "Extend park walkway lighting to 23:00".to_string(),
                summary_short: "Keep east-side park path lights on one extra hour in winter. Revoting is enabled until the deadline.".to_string(),
                diff_payload: serde_json::json!({
                    "full_text": "Demo proposal text:\n1. Extend walkway lighting on the east park path from 22:00 to 23:00 between November and February.\n2. Keep motion-dimming active after 23:00.\n3. Review electricity usage after 90 days.",
                    "explanatory_note": "Seeded demo record stored in memory only. Changes reset when the server restarts.",
                    "attachments": [
                        {
                            "title": "Experiment Charter (read-only)",
                            "meta": "GET /v1/documents/experiment-charter (SHA-256 verified)",
                            "url": "/v1/documents/experiment-charter"
                        }
                    ],
                    "versions": [
                        {
                            "version": "v1.1",
                            "date": (now - Duration::days(1)).format("%Y-%m-%d").to_string(),
                            "note": "Added 90-day energy review clause."
                        },
                        {
                            "version": "v1.0",
                            "date": (now - Duration::days(3)).format("%Y-%m-%d").to_string(),
                            "note": "Initial demo draft."
                        }
                    ],
                    "discussion_summary": "Main trade-off: evening visibility on the east path vs. modest extra power use during winter months.",
                    "arguments": [
                        {
                            "id": "pro-1",
                            "kind": "PRO",
                            "text": "The east walkway is used by commuters returning after 22:00.",
                            "base_votes": 11
                        },
                        {
                            "id": "con-1",
                            "kind": "CON",
                            "text": "Extra lighting increases power usage unless dimming stays active.",
                            "base_votes": 4
                        },
                        {
                            "id": "q-1",
                            "kind": "QUESTION",
                            "text": "Will the 90-day energy summary be published with the audit records?",
                            "base_votes": 3
                        }
                    ],
                    "treasury_entries": [
                        {
                            "status": "Planned (demo)",
                            "tone": "warn",
                            "amount_minor_units": 0,
                            "date": now.format("%Y-%m-%d").to_string(),
                            "comment": "No treasury ledger is implemented in this base experiment. This is a placeholder entry."
                        }
                    ]
                }),
                status: "VOTING".to_string(),
                allow_revote: true,
                voting_start_at: Some(now - Duration::days(2)),
                voting_end_at: Some(now + Duration::days(14)),
                created_at: now - Duration::days(3),
                updated_at: now - Duration::days(1),
            },
            PublicProposal {
                id: p2_id,
                title: "Open neighborhood tool library on Sundays".to_string(),
                summary_short: "Single-vote demo proposal (allow_revote = false) to test HTTP 409 REVOTE_DISABLED handling.".to_string(),
                diff_payload: serde_json::json!({
                    "full_text": "Demo proposal text:\n1. Open the tool library from 10:00 to 14:00 on Sundays using volunteer shifts.\n2. Voting on this proposal allows one ballot per nullifier (no revoting).",
                    "explanatory_note": "Use this proposal to test single-ballot enforcement in the local UI or via curl."
                }),
                status: "VOTING".to_string(),
                allow_revote: false,
                voting_start_at: Some(now - Duration::days(1)),
                voting_end_at: Some(now + Duration::days(7)),
                created_at: now - Duration::days(2),
                updated_at: now - Duration::days(1),
            },
            PublicProposal {
                id: p3_id,
                title: "Pilot courtyard composting bin (closed)".to_string(),
                summary_short: "Closed demo proposal (status = TALLIED) to verify that late ballot submissions return HTTP 400 VOTING_CLOSED.".to_string(),
                diff_payload: serde_json::json!({
                    "full_text": "Demo proposal text:\n1. Place one shared composting bin in the north courtyard for a 60-day trial.",
                    "explanatory_note": "This proposal is already tallied and no longer accepts ballots."
                }),
                status: "TALLIED".to_string(),
                allow_revote: true,
                voting_start_at: Some(now - Duration::days(10)),
                voting_end_at: Some(now - Duration::days(1)),
                created_at: now - Duration::days(11),
                updated_at: now - Duration::days(1),
            },
        ];

        let demo_entries = [
            (p1_id, "demo-nullifier-a", 1, "YES", snapshot_time),
            (
                p1_id,
                "demo-nullifier-b",
                1,
                "NO",
                snapshot_time + Duration::minutes(12),
            ),
            (
                p3_id,
                "demo-nullifier-c",
                1,
                "YES",
                snapshot_time + Duration::minutes(35),
            ),
        ];

        let ballots: Vec<StoredBallot> = demo_entries
            .into_iter()
            .map(|(proposal_id, nullifier, sequence_num, choice, ts)| {
                let receipt_hash = ballot_receipt_hash_hex(
                    proposal_id,
                    nullifier,
                    sequence_num,
                    choice,
                    ts.timestamp(),
                );
                StoredBallot {
                    proposal_id,
                    nullifier: nullifier.to_string(),
                    sequence_num,
                    choice: choice.to_string(),
                    amount_minor_units: 0,
                    receipt_hash,
                    submitted_at: ts,
                }
            })
            .collect();

        let sample_receipt_hash = ballots[0].receipt_hash.clone();

        let leaves: Vec<CanonicalBallotLeaf> = ballots
            .iter()
            .map(|b| CanonicalBallotLeaf {
                proposal_id: b.proposal_id,
                nullifier: b.nullifier.clone(),
                sequence_num: b.sequence_num,
                choice: b.choice.clone(),
                amount_minor_units: b.amount_minor_units,
                receipt_hash_hex: b.receipt_hash.clone(),
                submitted_at_unix: b.submitted_at.timestamp(),
            })
            .collect();

        let merkle_root_hex = MerkleTree::from_ballots(&leaves)
            .expect("demo merkle tree")
            .root_hex();
        let date_str = snapshot_date.format("%Y-%m-%d").to_string();
        let prev_hash = GENESIS_SNAPSHOT_HASH_HEX.to_string();
        let signing_payload =
            snapshot_signing_payload(&date_str, &prev_hash, &merkle_root_hex);

        // Development-only Ed25519 seed matching src/bin/audit_worker.rs.
        let signer = Ed25519SnapshotSigner::from_seed_bytes("pilot-ed25519-1", &[7u8; 32]);
        let signature_hex = futures_sign_sync(&signer, &signing_payload);
        let bundle_sha256_hex = sha256_hex(
            format!(
                "{date_str}|{prev_hash}|{merkle_root_hex}|{}|{}|{signature_hex}",
                ballots.len(),
                signer.key_id()
            )
            .as_bytes(),
        );

        let audit_snapshots = vec![StoredSnapshot {
            snapshot_date,
            prev_snapshot_hash_hex: prev_hash,
            merkle_root_hex,
            ballot_count: ballots.len() as i64,
            bundle_sha256_hex,
            signer_key_id: signer.key_id().to_string(),
            signature_hex,
            status: "PUBLISHED_DEMO".to_string(),
        }];

        Self {
            data: Mutex::new(MemoryData {
                proposals,
                ballots,
                idempotency_keys: HashMap::new(),
                audit_snapshots,
            }),
            sample_receipt_hash,
        }
    }

    pub fn sample_receipt_hash(&self) -> &str {
        &self.sample_receipt_hash
    }

    pub fn counts(&self) -> (usize, usize, usize) {
        let data = self.data.lock().expect("memory store lock");
        (
            data.proposals.len(),
            data.ballots.len(),
            data.audit_snapshots.len(),
        )
    }

    pub fn list_proposals(&self) -> Vec<PublicProposal> {
        let data = self.data.lock().expect("memory store lock");
        let mut out = data.proposals.clone();
        out.sort_by(|a, b| {
            let a_voting = if a.status == "VOTING" { 0 } else { 1 };
            let b_voting = if b.status == "VOTING" { 0 } else { 1 };
            a_voting
                .cmp(&b_voting)
                .then_with(|| a.voting_end_at.cmp(&b.voting_end_at))
                .then_with(|| b.created_at.cmp(&a.created_at))
        });
        out
    }

    pub fn check_idempotency(
        &self,
        proposal_id: Uuid,
        nullifier: &str,
        idem_key: Uuid,
        payload_hash: &str,
    ) -> Result<Option<StoredBallotResponse>, ApiError> {
        let data = self.data.lock().expect("memory store lock");
        let key = (proposal_id, nullifier.to_string(), idem_key);
        if let Some(entry) = data.idempotency_keys.get(&key) {
            if entry.payload_hash_hex != payload_hash {
                return Err(ApiError::IdempotencyConflict);
            }
            return Ok(Some(entry.response.clone()));
        }
        Ok(None)
    }

    pub fn insert_ballot(
        &self,
        proposal_id: Uuid,
        nullifier: String,
        sequence_num: i32,
        choice: String,
        idem_key: Uuid,
        payload_hash: String,
        submitted_at: DateTime<Utc>,
    ) -> Result<StoredBallotResponse, ApiError> {
        let mut data = self.data.lock().expect("memory store lock");

        // Re-check idempotency inside the critical section to handle concurrent retries.
        let idem_lookup = (proposal_id, nullifier.clone(), idem_key);
        if let Some(entry) = data.idempotency_keys.get(&idem_lookup) {
            if entry.payload_hash_hex != payload_hash {
                return Err(ApiError::IdempotencyConflict);
            }
            return Ok(entry.response.clone());
        }

        let Some(proposal) = data.proposals.iter().find(|p| p.id == proposal_id) else {
            return Err(ApiError::ProposalNotFound);
        };

        let window_open = proposal.status == "VOTING"
            && proposal
                .voting_start_at
                .map_or(true, |start| submitted_at >= start)
            && proposal
                .voting_end_at
                .map_or(true, |end| submitted_at <= end);
        if !window_open {
            return Err(ApiError::VotingClosed);
        }

        let allow_revote = proposal.allow_revote;

        let max_seq = data
            .ballots
            .iter()
            .filter(|b| b.proposal_id == proposal_id && b.nullifier == nullifier)
            .map(|b| b.sequence_num)
            .max();

        if let Some(current) = max_seq {
            if !allow_revote {
                return Err(ApiError::RevoteDisabled);
            }
            if sequence_num <= current {
                return Err(ApiError::StaleSequence(current));
            }
        }

        let receipt_hash = ballot_receipt_hash_hex(
            proposal_id,
            &nullifier,
            sequence_num,
            &choice,
            submitted_at.timestamp(),
        );

        data.ballots.push(StoredBallot {
            proposal_id,
            nullifier: nullifier.clone(),
            sequence_num,
            choice,
            amount_minor_units: 0,
            receipt_hash: receipt_hash.clone(),
            submitted_at,
        });

        let response = StoredBallotResponse {
            receipt_hash,
            sequence_num,
            submitted_at: submitted_at.to_rfc3339(),
        };

        data.idempotency_keys.insert(
            idem_lookup,
            IdempotencyEntry {
                payload_hash_hex: payload_hash,
                response: response.clone(),
            },
        );

        Ok(response)
    }

    pub fn list_snapshots(&self) -> Vec<StoredSnapshot> {
        let data = self.data.lock().expect("memory store lock");
        let mut out = data.audit_snapshots.clone();
        out.sort_by(|a, b| b.snapshot_date.cmp(&a.snapshot_date));
        out
    }

    pub fn find_ballot_and_proof(
        &self,
        receipt_hash: &str,
    ) -> Option<(StoredBallot, Option<(StoredSnapshot, Option<ClientMerkleProof>)>)> {
        let data = self.data.lock().expect("memory store lock");
        let target = data
            .ballots
            .iter()
            .find(|b| b.receipt_hash == receipt_hash)?
            .clone();

        let snapshot_date = target.submitted_at.date_naive();
        let snap = data
            .audit_snapshots
            .iter()
            .find(|s| s.snapshot_date == snapshot_date)
            .cloned();

        let snap_with_proof = snap.map(|s| {
            let mut day_rows: Vec<&StoredBallot> = data
                .ballots
                .iter()
                .filter(|b| b.submitted_at.date_naive() == snapshot_date)
                .collect();
            day_rows.sort_by(|a, b| {
                a.proposal_id
                    .cmp(&b.proposal_id)
                    .then_with(|| a.nullifier.cmp(&b.nullifier))
                    .then_with(|| a.sequence_num.cmp(&b.sequence_num))
            });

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

            let proof = MerkleTree::from_ballots(&leaves).ok().and_then(|tree| {
                tree.generate_proof(
                    &target_leaf.leaf_hash_hex(),
                    snapshot_date.format("%Y-%m-%d").to_string(),
                    s.prev_snapshot_hash_hex.clone(),
                    s.signer_key_id.clone(),
                    s.signature_hex.clone(),
                )
                .ok()
                .map(|p| ClientMerkleProof {
                    version: p.version,
                    leaf_hash_hex: p.leaf_hash_hex,
                    siblings: p.siblings,
                    merkle_root_hex: p.merkle_root_hex,
                })
            });

            (s, proof)
        });

        Some((target, snap_with_proof))
    }
}

/// Helper to sign the seeded demo snapshot synchronously during startup using ed25519-dalek.
fn futures_sign_sync(signer: &Ed25519SnapshotSigner, payload: &[u8]) -> String {
    signer.sign_payload_sync(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::merkle::{verify_proof_local, AuditProofV1};

    #[test]
    fn demo_store_seeds_proposals_ballots_and_verifiable_merkle_snapshot() {
        let store = MemoryStore::with_demo_data();
        assert_eq!(store.counts(), (3, 3, 1));

        let sample = store.sample_receipt_hash();
        let (ballot, snap_opt) = store
            .find_ballot_and_proof(sample)
            .expect("sample ballot found");
        assert_eq!(ballot.sequence_num, 1);

        let (snap, proof_opt) = snap_opt.expect("snapshot exists for demo ballot");
        let proof = proof_opt.expect("merkle proof generated");
        assert_eq!(proof.merkle_root_hex, snap.merkle_root_hex);

        let full_proof = AuditProofV1 {
            version: proof.version,
            snapshot_date: snap.snapshot_date.format("%Y-%m-%d").to_string(),
            prev_snapshot_hash_hex: snap.prev_snapshot_hash_hex,
            leaf_hash_hex: proof.leaf_hash_hex,
            siblings: proof.siblings,
            merkle_root_hex: proof.merkle_root_hex,
            signer_key_id: snap.signer_key_id,
            signature_hex: snap.signature_hex,
        };
        verify_proof_local(&full_proof, None).expect("local proof check passes");
    }

    #[test]
    fn demo_store_enforces_window_revote_and_idempotency() {
        let store = MemoryStore::with_demo_data();
        let now = Utc::now();
        let p_revote = Uuid::parse_str("11111111-1111-4111-8111-111111111101").unwrap();
        let p_single = Uuid::parse_str("11111111-1111-4111-8111-111111111102").unwrap();
        let p_closed = Uuid::parse_str("11111111-1111-4111-8111-111111111103").unwrap();

        let idem1 = Uuid::new_v4();
        let r1 = store
            .insert_ballot(
                p_revote,
                "n-test".into(),
                1,
                "YES".into(),
                idem1,
                "hash-1".into(),
                now,
            )
            .expect("first vote succeeds");

        // Idempotent replay returns same receipt
        let replay = store
            .check_idempotency(p_revote, "n-test", idem1, "hash-1")
            .unwrap()
            .expect("replay found");
        assert_eq!(replay.receipt_hash, r1.receipt_hash);

        // Same key with different payload fails
        assert!(matches!(
            store.check_idempotency(p_revote, "n-test", idem1, "hash-other"),
            Err(ApiError::IdempotencyConflict)
        ));

        // Revote with higher sequence succeeds
        let r2 = store
            .insert_ballot(
                p_revote,
                "n-test".into(),
                2,
                "NO".into(),
                Uuid::new_v4(),
                "hash-2".into(),
                now,
            )
            .expect("revote succeeds");
        assert_eq!(r2.sequence_num, 2);

        // Stale sequence fails
        assert!(matches!(
            store.insert_ballot(
                p_revote,
                "n-test".into(),
                2,
                "ABSTAIN".into(),
                Uuid::new_v4(),
                "hash-3".into(),
                now,
            ),
            Err(ApiError::StaleSequence(2))
        ));

        // Single-vote proposal rejects revote
        store
            .insert_ballot(
                p_single,
                "n-single".into(),
                1,
                "YES".into(),
                Uuid::new_v4(),
                "hash-s1".into(),
                now,
            )
            .expect("initial single vote succeeds");
        assert!(matches!(
            store.insert_ballot(
                p_single,
                "n-single".into(),
                2,
                "NO".into(),
                Uuid::new_v4(),
                "hash-s2".into(),
                now,
            ),
            Err(ApiError::RevoteDisabled)
        ));

        // Closed proposal rejects ballots
        assert!(matches!(
            store.insert_ballot(
                p_closed,
                "n-closed".into(),
                1,
                "YES".into(),
                Uuid::new_v4(),
                "hash-c1".into(),
                now,
            ),
            Err(ApiError::VotingClosed)
        ));
    }
}
