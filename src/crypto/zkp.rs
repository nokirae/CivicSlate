use crate::error::ApiError;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, Semaphore};
use uuid::Uuid;

pub const DEFAULT_ZKP_TIMEOUT: Duration = Duration::from_secs(2);

/// Reference helper for deriving a proposal-scoped nullifier (intended to run client-side).
/// Identity secrets and voter credentials are never sent to or stored on the server.
pub fn derive_scoped_nullifier_hex(identity_secret: &[u8], proposal_id: Uuid) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"civic-slate|nullifier|v1|");
    hasher.update(proposal_id.as_bytes());
    hasher.update(b"|");
    hasher.update(identity_secret);
    hex::encode(hasher.finalize())
}

/// Runs ZKP verification in a dedicated thread pool with a bounded queue and timeout.
/// Returns the check duration on success for latency metrics.
///
/// **DEV / PILOT STUB:** This function does NOT perform real Groth16 or Semaphore
/// cryptographic verification. It only checks basic input format (non-empty valid hex
/// for `proof_hex`, non-empty `nullifier`, non-nil `proposal_id`) to exercise pool
/// isolation, timeouts, rate limiting, and metrics. Do not use in production.
pub async fn verify_zkp_isolated(
    pool: Arc<rayon::ThreadPool>,
    permits: Arc<Semaphore>,
    proposal_id: Uuid,
    nullifier: String,
    proof_hex: String,
) -> Result<Duration, ApiError> {
    verify_zkp_isolated_with_timeout(
        pool,
        permits,
        proposal_id,
        nullifier,
        proof_hex,
        DEFAULT_ZKP_TIMEOUT,
    )
    .await
}

pub async fn verify_zkp_isolated_with_timeout(
    pool: Arc<rayon::ThreadPool>,
    permits: Arc<Semaphore>,
    proposal_id: Uuid,
    nullifier: String,
    proof_hex: String,
    timeout: Duration,
) -> Result<Duration, ApiError> {
    // Reject immediately when the verifier queue is full.
    let _permit = permits.try_acquire().map_err(|_| ApiError::VerifierBusy)?;

    let started = Instant::now();
    let (tx, rx) = oneshot::channel();
    pool.spawn(move || {
        // DEV / PILOT STUB: real Groth16 / Semaphore verification is not implemented.
        // Only basic input format is checked to exercise pool isolation and L3 penalties.
        let trimmed = proof_hex.trim();
        let valid = !trimmed.is_empty()
            && !nullifier.trim().is_empty()
            && !proposal_id.is_nil()
            && hex::decode(trimmed).is_ok();
        let _ = tx.send(valid);
    });

    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(true)) => Ok(started.elapsed()),
        Ok(Ok(false)) => Err(ApiError::InvalidZkp),
        Ok(Err(_)) | Err(_) => Err(ApiError::VerifierBusy),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_nullifier_differs_across_proposals_and_secrets() {
        let p1 = Uuid::parse_str("11111111-1111-1111-1111-111111111111").unwrap();
        let p2 = Uuid::parse_str("22222222-2222-2222-2222-222222222222").unwrap();
        let secret_a = b"client-only-identity-secret-a";
        let secret_b = b"client-only-identity-secret-b";

        let n_a_p1 = derive_scoped_nullifier_hex(secret_a, p1);
        let n_a_p1_repeat = derive_scoped_nullifier_hex(secret_a, p1);
        let n_a_p2 = derive_scoped_nullifier_hex(secret_a, p2);
        let n_b_p1 = derive_scoped_nullifier_hex(secret_b, p1);

        assert_eq!(n_a_p1, n_a_p1_repeat);
        assert_ne!(n_a_p1, n_a_p2);
        assert_ne!(n_a_p1, n_b_p1);
        assert_eq!(n_a_p1.len(), 64);
    }

    #[tokio::test]
    async fn verify_zkp_rejects_empty_and_non_hex_proofs() {
        let pool = Arc::new(rayon::ThreadPoolBuilder::new().num_threads(1).build().unwrap());
        let permits = Arc::new(Semaphore::new(4));
        let p = Uuid::new_v4();

        let ok = verify_zkp_isolated(pool.clone(), permits.clone(), p, "n-1".into(), "deadbeef".into()).await;
        assert!(ok.is_ok());

        let empty = verify_zkp_isolated(pool.clone(), permits.clone(), p, "n-1".into(), "".into()).await;
        assert!(matches!(empty, Err(ApiError::InvalidZkp)));

        let bad_hex = verify_zkp_isolated(pool, permits, p, "n-1".into(), "not-hex-zzz".into()).await;
        assert!(matches!(bad_hex, Err(ApiError::InvalidZkp)));
    }

    #[tokio::test]
    async fn verify_zkp_returns_busy_when_queue_full() {
        let pool = Arc::new(rayon::ThreadPoolBuilder::new().num_threads(1).build().unwrap());
        let permits = Arc::new(Semaphore::new(1));
        let _held = permits.clone().acquire_owned().await.unwrap();

        let res = verify_zkp_isolated_with_timeout(
            pool,
            permits,
            Uuid::new_v4(),
            "n-1".into(),
            "aa".into(),
            Duration::from_millis(50),
        )
        .await;
        assert!(matches!(res, Err(ApiError::VerifierBusy)));
    }

    #[tokio::test]
    async fn verify_zkp_times_out_when_pool_is_stalled() {
        let pool = Arc::new(rayon::ThreadPoolBuilder::new().num_threads(1).build().unwrap());
        let permits = Arc::new(Semaphore::new(2));

        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        pool.spawn(move || {
            let _ = release_rx.recv_timeout(Duration::from_secs(2));
        });

        let res = verify_zkp_isolated_with_timeout(
            pool,
            permits,
            Uuid::new_v4(),
            "n-1".into(),
            "aa".into(),
            Duration::from_millis(30),
        )
        .await;
        let _ = release_tx.send(());

        assert!(matches!(res, Err(ApiError::VerifierBusy)));
    }
}
