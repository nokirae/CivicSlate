use crate::api::metrics::AppMetrics;
use crate::api::rate_limit::RateLimiter;
use crate::documents::DocumentStore;
use crate::store::AppBackend;
use std::sync::Arc;
use tokio::sync::Semaphore;

#[derive(Clone)]
pub struct AppState {
    /// Storage backend (`Memory` by default for zero-setup local runs, or `Postgres` when `DATABASE_URL` is set)
    pub backend: AppBackend,
    /// Dedicated thread pool for CPU-bound ZKP verification so async tokio workers stay unblocked
    pub zkp_pool: Arc<rayon::ThreadPool>,
    /// Bounded ZKP queue (CPU DoS protection)
    pub zkp_permits: Arc<Semaphore>,
    /// Three-tier in-memory rate limiter (L1 edge, L2 per-nullifier, L3 invalid-ZKP penalty)
    pub rate_limiter: Arc<RateLimiter>,
    /// Lock-free request and ZKP latency counters (no PII)
    pub metrics: Arc<AppMetrics>,
    /// Read-only versioned charters and governance documents (SHA-256 verified)
    pub documents: Arc<DocumentStore>,
}
