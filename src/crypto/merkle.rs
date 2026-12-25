use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

pub const AUDIT_PROOF_VERSION: &str = "mvp.audit.proof.v1";
const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;

#[derive(Debug, Error)]
pub enum MerkleError {
    #[error("empty ballot leaf set")]
    EmptyLeaves,
    #[error("unsupported proof version: {0}")]
    UnsupportedVersion(String),
    #[error("leaf not found in snapshot")]
    LeafNotFound,
    #[error("invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("invalid signature")]
    InvalidSignature,
    #[error("root mismatch: expected {expected}, got {actual}")]
    RootMismatch { expected: String, actual: String },
}

/// Canonical ballot leaf record for audit snapshots.
/// Monetary amounts use fixed integer minor units (`amount_minor_units`)
/// to avoid floating-point and locale issues.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CanonicalBallotLeaf {
    pub proposal_id: Uuid,
    pub nullifier: String,
    pub sequence_num: i32,
    pub choice: String,
    pub amount_minor_units: i64,
    pub receipt_hash_hex: String,
    pub submitted_at_unix: i64,
}

impl CanonicalBallotLeaf {
    /// Deterministic UTF-8 serialization independent of JSON key order.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let escaped_choice = escape_pipe_field(&self.choice);
        let escaped_nullifier = escape_pipe_field(&self.nullifier);
        format!(
            "v1|{}|{}|{}|{}|{}|{}|{}",
            self.proposal_id,
            escaped_nullifier,
            self.sequence_num,
            escaped_choice,
            self.amount_minor_units,
            self.receipt_hash_hex.to_ascii_lowercase(),
                self.submitted_at_unix
        )
            .into_bytes()
    }

    /// H(0x00 || canonical_bytes)
    pub fn leaf_hash(&self) -> [u8; 32] {
        hash_leaf(&self.canonical_bytes())
    }

    pub fn leaf_hash_hex(&self) -> String {
        hex::encode(self.leaf_hash())
    }
}

fn escape_pipe_field(input: &str) -> String {
    input.replace('\\', "\\\\").replace('|', "\\|")
}

/// H(0x00 || data)
pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_PREFIX]);
    hasher.update(data);
    hasher.finalize().into()
}

/// H(0x01 || left || right)
pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([NODE_PREFIX]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SiblingSide {
    Left,
    Right,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProofStep {
    pub side: SiblingSide,
    pub hash_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditProofV1 {
    pub version: String,
    pub snapshot_date: String,
    pub prev_snapshot_hash_hex: String,
    pub leaf_hash_hex: String,
    pub siblings: Vec<ProofStep>,
    pub merkle_root_hex: String,
    pub signer_key_id: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone)]
pub struct MerkleTree {
    /// Tree levels: `levels[0]` holds lexicographically sorted leaf hashes,
    /// and the last level holds `[root]`.
    levels: Vec<Vec<[u8; 32]>>,
}

impl MerkleTree {
    /// Builds a Merkle tree from canonical ballot leaves:
    /// 1) compute `leaf_hash` for each leaf;
    /// 2) sort hashes lexicographically (by SHA-256 bytes);
    /// 3) on odd levels, duplicate the last node (`duplicate_last`).
    pub fn from_ballots(ballots: &[CanonicalBallotLeaf]) -> Result<Self, MerkleError> {
        if ballots.is_empty() {
            return Err(MerkleError::EmptyLeaves);
        }

        let mut leaves: Vec<[u8; 32]> = ballots.iter().map(CanonicalBallotLeaf::leaf_hash).collect();
        leaves.sort_unstable();

        let mut levels = vec![leaves];

        while levels.last().unwrap().len() > 1 {
            let current = levels.last().unwrap();
            let mut next = Vec::with_capacity(current.len().div_ceil(2));

            let mut i = 0;
            while i < current.len() {
                let left = current[i];
                let right = if i + 1 < current.len() {
                    current[i + 1]
                } else {
                    // duplicate_last rule for odd node counts.
                    current[i]
                };
                next.push(hash_node(&left, &right));
                i += 2;
            }

            levels.push(next);
        }

        Ok(Self { levels })
    }

    pub fn root(&self) -> [u8; 32] {
        self.levels.last().unwrap()[0]
    }

    pub fn root_hex(&self) -> String {
        hex::encode(self.root())
    }

    /// Generates an `mvp.audit.proof.v1` proof for a specific `leaf_hash_hex`.
    pub fn generate_proof(
        &self,
        leaf_hash_hex: &str,
        snapshot_date: impl Into<String>,
        prev_snapshot_hash_hex: impl Into<String>,
        signer_key_id: impl Into<String>,
        signature_hex: impl Into<String>,
    ) -> Result<AuditProofV1, MerkleError> {
        let target = decode_hash32(leaf_hash_hex)?;

        let mut idx = self.levels[0]
        .iter()
        .position(|h| h == &target)
        .ok_or(MerkleError::LeafNotFound)?;

        let mut siblings = Vec::new();

        for level in &self.levels[..self.levels.len() - 1] {
            let sibling = if idx % 2 == 0 {
                let right = if idx + 1 < level.len() {
                    level[idx + 1]
                } else {
                    level[idx]
                };
                siblings.push(ProofStep {
                    side: SiblingSide::Right,
                    hash_hex: hex::encode(right),
                });
                right
            } else {
                let left = level[idx - 1];
                siblings.push(ProofStep {
                    side: SiblingSide::Left,
                    hash_hex: hex::encode(left),
                });
                left
            };

            let _ = sibling;
            idx /= 2;
        }

        Ok(AuditProofV1 {
            version: AUDIT_PROOF_VERSION.to_string(),
           snapshot_date: snapshot_date.into(),
           prev_snapshot_hash_hex: prev_snapshot_hash_hex.into(),
           leaf_hash_hex: hex::encode(target),
           siblings,
           merkle_root_hex: self.root_hex(),
           signer_key_id: signer_key_id.into(),
           signature_hex: signature_hex.into(),
        })
    }
}

/// Canonical message signed by the audit key for an `AuditSnapshot`.
pub fn snapshot_signing_payload(
    snapshot_date: &str,
    prev_snapshot_hash_hex: &str,
    merkle_root_hex: &str,
) -> Vec<u8> {
    format!(
        "snapshot|v1|{}|{}|{}",
        snapshot_date,
        prev_snapshot_hash_hex.to_ascii_lowercase(),
            merkle_root_hex.to_ascii_lowercase()
    )
        .into_bytes()
}

/// Local verification of `mvp.audit.proof.v1` without trusting a server-side verify endpoint.
/// If `expected_leaf` is provided, its hash is also checked against the proof leaf.
pub fn verify_proof_local(
    proof: &AuditProofV1,
    expected_leaf: Option<&CanonicalBallotLeaf>,
) -> Result<(), MerkleError> {
    if proof.version != AUDIT_PROOF_VERSION {
        return Err(MerkleError::UnsupportedVersion(proof.version.clone()));
    }

    let mut current = decode_hash32(&proof.leaf_hash_hex)?;

    if let Some(ballot) = expected_leaf {
        let computed_leaf = ballot.leaf_hash();
        if computed_leaf != current {
            return Err(MerkleError::RootMismatch {
                expected: hex::encode(computed_leaf),
                       actual: proof.leaf_hash_hex.clone(),
            });
        }
    }

    for step in &proof.siblings {
        let sibling = decode_hash32(&step.hash_hex)?;
        current = match step.side {
            SiblingSide::Left => hash_node(&sibling, &current),
            SiblingSide::Right => hash_node(&current, &sibling),
        };
    }

    let computed_root_hex = hex::encode(current);
    let expected_root_hex = proof.merkle_root_hex.to_ascii_lowercase();

    if computed_root_hex != expected_root_hex {
        return Err(MerkleError::RootMismatch {
            expected: expected_root_hex,
            actual: computed_root_hex,
        });
    }

    Ok(())
}

fn decode_hash32(hex_str: &str) -> Result<[u8; 32], MerkleError> {
    let bytes = hex::decode(hex_str.trim()).map_err(|e| MerkleError::InvalidHex(e.to_string()))?;
    if bytes.len() != 32 {
        return Err(MerkleError::InvalidHex(format!(
            "expected 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ballot(seq: i32, choice: &str) -> CanonicalBallotLeaf {
        CanonicalBallotLeaf {
            proposal_id: Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap(),
            nullifier: format!("nullifier-{}", seq),
            sequence_num: seq,
            choice: choice.to_string(),
            amount_minor_units: 0,
            receipt_hash_hex: "aa".repeat(32),
            submitted_at_unix: 1_797_700_000 + i64::from(seq),
        }
    }

    #[test]
    fn odd_leaves_duplicate_last_and_verify_proof() {
        let ballots = vec![
            sample_ballot(1, "YES"),
            sample_ballot(2, "NO"),
            sample_ballot(3, "ABSTAIN"),
        ];

        let tree = MerkleTree::from_ballots(&ballots).unwrap();
        let leaf_hex = ballots[1].leaf_hash_hex();

        let proof = tree
        .generate_proof(
            &leaf_hex,
            "2026-12-19",
            "00".repeat(32),
                        "key-2026-12",
                        "deadbeef",
        )
        .unwrap();

        assert_eq!(proof.version, AUDIT_PROOF_VERSION);
        verify_proof_local(&proof, Some(&ballots[1])).unwrap();
    }

    #[test]
    fn tampered_choice_fails_leaf_check() {
        let ballots = vec![sample_ballot(1, "YES"), sample_ballot(2, "NO")];
        let tree = MerkleTree::from_ballots(&ballots).unwrap();

        let proof = tree
        .generate_proof(
            &ballots[0].leaf_hash_hex(),
                        "2026-12-19",
                        "00".repeat(32),
                        "key-2026-12",
                        "deadbeef",
        )
        .unwrap();

        let mut tampered = ballots[0].clone();
        tampered.choice = "NO".to_string();

        assert!(verify_proof_local(&proof, Some(&tampered)).is_err());
    }
}

/// Computes a hex Merkle root directly from 32-byte hex leaf hashes,
/// sorting leaves, duplicating the last node on odd levels, and applying `hash_node` (`0x01`).
pub fn compute_root_from_leaf_hashes_hex(leaf_hashes_hex: &[String]) -> Result<String, MerkleError> {
    if leaf_hashes_hex.is_empty() {
        return Err(MerkleError::EmptyLeaves);
    }

    let mut level: Vec<[u8; 32]> = Vec::with_capacity(leaf_hashes_hex.len());
    for h in leaf_hashes_hex {
        let bytes = hex::decode(h.trim()).map_err(|e| MerkleError::InvalidHex(e.to_string()))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| MerkleError::InvalidHex("leaf hash must be 32 bytes".to_string()))?;
        level.push(arr);
    }

    level.sort_unstable();

    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().expect("non-empty level");
            level.push(last);
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(hash_node(&pair[0], &pair[1]));
        }
        level = next;
    }

    Ok(hex::encode(level[0]))
}
