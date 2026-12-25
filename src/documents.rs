use chrono::{DateTime, Utc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::Arc;

pub const DOCUMENT_HASH_ALGORITHM: &str = "sha256";
pub const DOCUMENT_HASH_INPUT: &str = "utf8_body";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DocumentKind {
    Charter,
    Bylaw,
    Policy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentVersion {
    pub version: String,
    pub published_at: DateTime<Utc>,
    pub change_note: String,
    pub body: String,
    pub hash_algorithm: &'static str,
    pub hash_input: &'static str,
    pub sha256_hex: String,
}

impl DocumentVersion {
    pub fn new(
        version: impl Into<String>,
        published_at: DateTime<Utc>,
        change_note: impl Into<String>,
        body: impl Into<String>,
    ) -> Self {
        let body = body.into();
        let sha256_hex = sha256_utf8_hex(&body);
        Self {
            version: version.into(),
            published_at,
            change_note: change_note.into(),
            body,
            hash_algorithm: DOCUMENT_HASH_ALGORITHM,
            hash_input: DOCUMENT_HASH_INPUT,
            sha256_hex,
        }
    }

    pub fn verify_digest(&self) -> bool {
        sha256_utf8_hex(&self.body) == self.sha256_hex
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentRecord {
    pub id: String,
    pub title: String,
    pub kind: DocumentKind,
    pub read_only: bool,
    pub versions: Vec<DocumentVersion>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentSummary {
    pub id: String,
    pub title: String,
    pub kind: DocumentKind,
    pub read_only: bool,
    pub latest_version: String,
    pub latest_sha256_hex: String,
    pub latest_published_at: DateTime<Utc>,
    pub hash_algorithm: &'static str,
    pub hash_input: &'static str,
    pub version_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DocumentVersionView {
    pub document_id: String,
    pub title: String,
    pub kind: DocumentKind,
    pub read_only: bool,
    pub version: String,
    pub published_at: DateTime<Utc>,
    pub change_note: String,
    pub body: String,
    pub hash_algorithm: &'static str,
    pub hash_input: &'static str,
    pub sha256_hex: String,
}

/// Read-only store of versioned governance documents and charters.
///
/// This experimental layer serves immutable text records paired with SHA-256 digests
/// of the exact UTF-8 `body` bytes so clients can check integrity locally.
/// Mutation endpoints are intentionally absent.
#[derive(Debug, Clone)]
pub struct DocumentStore {
    documents: Arc<Vec<DocumentRecord>>,
}

impl DocumentStore {
    pub fn from_records(documents: Vec<DocumentRecord>) -> Self {
        Self {
            documents: Arc::new(documents),
        }
    }

    pub fn with_seed_documents() -> Self {
        let t_v1 = DateTime::parse_from_rfc3339("2026-12-19T10:00:00Z")
            .expect("valid timestamp")
            .with_timezone(&Utc);
        let t_v2 = DateTime::parse_from_rfc3339("2026-12-25T12:00:00Z")
            .expect("valid timestamp")
            .with_timezone(&Utc);

        let documents = vec![
            DocumentRecord {
                id: "experiment-charter".to_string(),
                title: "CivicSlate Experiment Charter".to_string(),
                kind: DocumentKind::Charter,
                read_only: true,
                versions: vec![
                    DocumentVersion::new(
                        "0.1",
                        t_v1,
                        "Initial draft describing the local ballot ledger experiment.",
                        "CivicSlate is an experimental open-source codebase for exploring append-only voting records, Merkle receipt verification, and read-only governance texts.\n\nIt is not a production voting system and makes no legal or security guarantees.",
                    ),
                    DocumentVersion::new(
                        "0.2",
                        t_v2,
                        "Clarified scope, ZKP stub status, and read-only document integrity hashing.",
                        "CivicSlate is an experimental open-source codebase for exploring append-only voting records, Merkle receipt verification, and read-only governance texts.\n\nScope:\n- Append-only ballot storage (PostgreSQL or ephemeral in-memory demo mode).\n- SHA-256 Merkle tree snapshots signed with Ed25519 (dev seed in local binaries).\n- Read-only versioned charters/documents with SHA-256 digests of the UTF-8 body.\n\nOut of scope for this base experiment:\n- Real zero-knowledge proof verification (current ZKP check is a format stub).\n- Identity verification, KYC, PII storage, and voter credential issuance.\n- Legal binding effect or production deployment guarantees.",
                    ),
                ],
            },
            DocumentRecord {
                id: "voting-rules".to_string(),
                title: "Ballot Submission and Revoting Rules".to_string(),
                kind: DocumentKind::Bylaw,
                read_only: true,
                versions: vec![DocumentVersion::new(
                    "0.1",
                    t_v2,
                    "Documented proposal status, voting window, idempotency, and revote semantics.",
                    "1. A ballot is accepted only when a proposal has status VOTING and the current UTC time is inside [voting_start_at, voting_end_at] (when bounds are set).\n2. Every POST /v1/proposals/:id/ballots request requires a UUID Idempotency-Key header. Repeating the same key with an identical payload returns HTTP 200 with the original receipt. Reusing the key with a different payload returns HTTP 409.\n3. Each (proposal_id, nullifier, sequence_num) tuple is unique. When allow_revote is true, a voter submits a higher sequence_num to supersede an earlier ballot. When allow_revote is false, a second ballot for the same nullifier returns HTTP 409.\n4. In PostgreSQL mode, ballots are append-only (UPDATE and DELETE are blocked by trigger). The effective_ballots view selects the highest sequence_num per (proposal_id, nullifier) within voting_end_at.",
                )],
            },
            DocumentRecord {
                id: "identity-and-privacy-scope".to_string(),
                title: "Identity, Credentials, and Privacy Scope".to_string(),
                kind: DocumentKind::Policy,
                read_only: true,
                versions: vec![DocumentVersion::new(
                    "0.1",
                    t_v2,
                    "Explicit record of what is implemented vs. out of scope for identity and credentials.",
                    "This base experiment intentionally excludes PII, KYC, citizen registries, and credential issuance.\n\nWhat exists in the repository:\n- src/identity/mod.rs defines an unimplemented IdentityProvider trait with one method: is_eligible_commitment(proposal_id, commitment_hex).\n- HTTP request logging omits client IPs, Authorization, Cookie, User-Agent, Idempotency-Key, query strings, request bodies, and proofs.\n- Ballot records store only proposal_id, nullifier, sequence_num, choice, amount_minor_units, receipt_hash, and submitted_at.\n\nWhat does NOT exist in this repository:\n- No IdentityProvider implementation or wiring into HTTP routes.\n- No voter registry, credential issuer, revocation list, or biometric/KYC flow.\n- No real Groth16/Semaphore proof verifier (src/crypto/zkp.rs checks hex format only).",
                )],
            },
        ];

        Self::from_records(documents)
    }

    pub fn list_summaries(&self) -> Vec<DocumentSummary> {
        self.documents
            .iter()
            .filter_map(|doc| {
                let latest = doc.versions.last()?;
                Some(DocumentSummary {
                    id: doc.id.clone(),
                    title: doc.title.clone(),
                    kind: doc.kind,
                    read_only: doc.read_only,
                    latest_version: latest.version.clone(),
                    latest_sha256_hex: latest.sha256_hex.clone(),
                    latest_published_at: latest.published_at,
                    hash_algorithm: latest.hash_algorithm,
                    hash_input: latest.hash_input,
                    version_count: doc.versions.len(),
                })
            })
            .collect()
    }

    pub fn get_by_id(&self, id: &str) -> Option<&DocumentRecord> {
        self.documents.iter().find(|doc| doc.id == id)
    }

    pub fn get_version(&self, id: &str, version: &str) -> Option<DocumentVersionView> {
        let doc = self.get_by_id(id)?;
        let ver = doc.versions.iter().find(|v| v.version == version)?;
        Some(DocumentVersionView {
            document_id: doc.id.clone(),
            title: doc.title.clone(),
            kind: doc.kind,
            read_only: doc.read_only,
            version: ver.version.clone(),
            published_at: ver.published_at,
            change_note: ver.change_note.clone(),
            body: ver.body.clone(),
            hash_algorithm: ver.hash_algorithm,
            hash_input: ver.hash_input,
            sha256_hex: ver.sha256_hex.clone(),
        })
    }

    pub fn verify_all_digests(&self) -> bool {
        self.documents
            .iter()
            .all(|doc| doc.versions.iter().all(DocumentVersion::verify_digest))
    }

    pub fn len(&self) -> usize {
        self.documents.len()
    }

    pub fn is_empty(&self) -> bool {
        self.documents.is_empty()
    }
}

pub fn sha256_utf8_hex(body: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(body.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_documents_have_valid_sha256_digests() {
        let store = DocumentStore::with_seed_documents();
        assert_eq!(store.len(), 3);
        assert!(store.verify_all_digests());

        let summaries = store.list_summaries();
        assert_eq!(summaries.len(), 3);
        let charter = summaries
            .iter()
            .find(|s| s.id == "experiment-charter")
            .expect("charter summary");
        assert_eq!(charter.latest_version, "0.2");
        assert_eq!(charter.version_count, 2);
        assert_eq!(charter.latest_sha256_hex.len(), 64);
    }

    #[test]
    fn tampered_body_fails_digest_verification() {
        let mut version = DocumentVersion::new("0.1", Utc::now(), "init", "original text");
        assert!(version.verify_digest());

        version.body = "modified text".to_string();
        assert!(!version.verify_digest());
    }

    #[test]
    fn version_lookup_returns_specific_immutable_revision() {
        let store = DocumentStore::with_seed_documents();
        let v1 = store
            .get_version("experiment-charter", "0.1")
            .expect("v0.1 exists");
        let v2 = store
            .get_version("experiment-charter", "0.2")
            .expect("v0.2 exists");

        assert_ne!(v1.sha256_hex, v2.sha256_hex);
        assert_eq!(v1.hash_input, DOCUMENT_HASH_INPUT);
        assert!(store.get_version("experiment-charter", "9.9").is_none());
        assert!(store.get_by_id("missing-doc").is_none());
    }
}
