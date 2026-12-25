use async_trait::async_trait;
use uuid::Uuid;

/// Placeholder interface for voter eligibility checks.
/// No implementation exists in this base experiment; identity verification,
/// KYC, and credential issuance are intentionally out of scope.
#[async_trait]
pub trait IdentityProvider: Send + Sync {
    async fn is_eligible_commitment(&self, proposal_id: Uuid, commitment_hex: &str) -> Result<bool, String>;
}
