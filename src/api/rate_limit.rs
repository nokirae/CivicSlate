use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitLayer {
    Edge,
    Nullifier,
    ZkpPenalty,
}

impl RateLimitLayer {
    pub fn as_str(self) -> &'static str {
        match self {
            RateLimitLayer::Edge => "L1_EDGE",
            RateLimitLayer::Nullifier => "L2_NULLIFIER",
            RateLimitLayer::ZkpPenalty => "L3_ZKP_PENALTY",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitRejection {
    pub layer: RateLimitLayer,
    pub retry_after_sec: u64,
}

#[derive(Debug, Clone)]
pub struct RateLimitConfig {
    /// L1 (edge): soft global token bucket to absorb bursts without blocking NAT/CGNAT subnets.
    pub edge_burst: f64,
    pub edge_refill_per_sec: f64,
    /// L2 (per_nullifier): bucket keyed by `proposal_id:nullifier`.
    pub nullifier_burst: f64,
    pub nullifier_refill_per_sec: f64,
    pub nullifier_ttl: Duration,
    /// L3 (invalid_zkp_penalty): failure threshold and exponential backoff capped at `zkp_penalty_max_sec`.
    pub zkp_penalty_threshold: u32,
    pub zkp_penalty_base_sec: u64,
    pub zkp_penalty_max_sec: u64,
    pub zkp_penalty_ttl: Duration,
    /// Daily rotation interval for the in-memory ephemeral salt (never persisted to disk).
    pub salt_rotation_interval: Duration,
    /// Periodic TTL sweep interval for in-memory maps.
    pub cleanup_every_ops: u64,
    pub max_entries: usize,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            edge_burst: 500.0,
            edge_refill_per_sec: 100.0,
            nullifier_burst: 6.0,
            nullifier_refill_per_sec: 0.5,
            nullifier_ttl: Duration::from_secs(600),
            zkp_penalty_threshold: 3,
            zkp_penalty_base_sec: 2,
            zkp_penalty_max_sec: 60,
            zkp_penalty_ttl: Duration::from_secs(600),
            salt_rotation_interval: Duration::from_secs(86_400),
            cleanup_every_ops: 256,
            max_entries: 100_000,
        }
    }
}

#[derive(Debug, Clone)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

impl TokenBucket {
    fn new(burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            last_refill: now,
            last_seen: now,
        }
    }

    fn try_consume(&mut self, burst: f64, refill_per_sec: f64, now: Instant) -> Result<(), u64> {
        let elapsed = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * refill_per_sec).min(burst);
        self.last_refill = now;
        self.last_seen = now;

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let needed = 1.0 - self.tokens;
            let wait_secs = if refill_per_sec > 0.0 {
                (needed / refill_per_sec).ceil() as u64
            } else {
                60
            };
            Err(wait_secs.max(1))
        }
    }
}

#[derive(Debug, Clone)]
struct PenaltyEntry {
    failures: u32,
    blocked_until: Option<Instant>,
    last_seen: Instant,
}

struct LimiterState {
    edge: TokenBucket,
    nullifiers: HashMap<String, TokenBucket>,
    /// Key is an ephemeral SHA-256 hash using a daily-rotated in-memory salt (no PII, never written to disk).
    zkp_penalties: HashMap<[u8; 32], PenaltyEntry>,
    salt: [u8; 32],
    salt_created_at: Instant,
    ops_since_cleanup: u64,
}

pub struct RateLimiter {
    config: RateLimitConfig,
    state: Mutex<LimiterState>,
}

fn generate_ephemeral_salt() -> [u8; 32] {
    let mut salt = [0u8; 32];
    salt[..16].copy_from_slice(Uuid::new_v4().as_bytes());
    salt[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    salt
}

fn hash_penalty_key(salt: &[u8; 32], proposal_id: Uuid, subject: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(salt);
    hasher.update(b"|zkp-penalty|v1|");
    hasher.update(proposal_id.as_bytes());
    hasher.update(b"|");
    hasher.update(subject.as_bytes());
    hasher.finalize().into()
}

fn compute_backoff_secs(failures: u32, threshold: u32, base_sec: u64, max_sec: u64) -> u64 {
    let over = failures.saturating_sub(threshold).min(16);
    let multiplier = 1u64.checked_shl(over).unwrap_or(u64::MAX);
    base_sec.saturating_mul(multiplier).min(max_sec).max(1)
}

impl RateLimiter {
    pub fn new(config: RateLimitConfig) -> Self {
        let now = Instant::now();
        let edge_burst = config.edge_burst;
        Self {
            config,
            state: Mutex::new(LimiterState {
                edge: TokenBucket::new(edge_burst, now),
                nullifiers: HashMap::new(),
                zkp_penalties: HashMap::new(),
                salt: generate_ephemeral_salt(),
                salt_created_at: now,
                ops_since_cleanup: 0,
            }),
        }
    }

    fn maintain(&self, state: &mut LimiterState, now: Instant) {
        if now.saturating_duration_since(state.salt_created_at)
            >= self.config.salt_rotation_interval
        {
            state.salt = generate_ephemeral_salt();
            state.salt_created_at = now;
            // Previous hash keys cannot be reproduced after salt rotation.
            state.zkp_penalties.clear();
        }

        state.ops_since_cleanup = state.ops_since_cleanup.saturating_add(1);
        if state.ops_since_cleanup >= self.config.cleanup_every_ops {
            state.ops_since_cleanup = 0;
            let nullifier_ttl = self.config.nullifier_ttl;
            let penalty_ttl = self.config.zkp_penalty_ttl;
            state
                .nullifiers
                .retain(|_, b| now.saturating_duration_since(b.last_seen) < nullifier_ttl);
            state
                .zkp_penalties
                .retain(|_, p| now.saturating_duration_since(p.last_seen) < penalty_ttl);
        }
    }

    /// L1: soft global token bucket.
    pub fn check_edge(&self) -> Result<(), RateLimitRejection> {
        self.check_edge_at(Instant::now())
    }

    pub fn check_edge_at(&self, now: Instant) -> Result<(), RateLimitRejection> {
        let mut state = self.state.lock().expect("rate limiter mutex");
        self.maintain(&mut state, now);

        state
            .edge
            .try_consume(
                self.config.edge_burst,
                self.config.edge_refill_per_sec,
                now,
            )
            .map_err(|retry_after_sec| RateLimitRejection {
                layer: RateLimitLayer::Edge,
                retry_after_sec,
            })
    }

    /// L3: check whether an invalid-ZKP penalty backoff is currently active.
    pub fn check_zkp_penalty(&self, proposal_id: Uuid, subject: &str) -> Result<(), RateLimitRejection> {
        self.check_zkp_penalty_at(proposal_id, subject, Instant::now())
    }

    pub fn check_zkp_penalty_at(
        &self,
        proposal_id: Uuid,
        subject: &str,
        now: Instant,
    ) -> Result<(), RateLimitRejection> {
        let mut state = self.state.lock().expect("rate limiter mutex");
        self.maintain(&mut state, now);

        let key = hash_penalty_key(&state.salt, proposal_id, subject);
        if let Some(entry) = state.zkp_penalties.get(&key) {
            if let Some(until) = entry.blocked_until {
                if until > now {
                    let wait = until.duration_since(now).as_secs_f64().ceil() as u64;
                    return Err(RateLimitRejection {
                        layer: RateLimitLayer::ZkpPenalty,
                        retry_after_sec: wait.max(1).min(self.config.zkp_penalty_max_sec),
                    });
                }
            }
        }
        Ok(())
    }

    /// L2: per-key token bucket for `proposal_id:nullifier_hex`.
    pub fn check_nullifier(
        &self,
        proposal_id: Uuid,
        nullifier: &str,
    ) -> Result<(), RateLimitRejection> {
        self.check_nullifier_at(proposal_id, nullifier, Instant::now())
    }

    pub fn check_nullifier_at(
        &self,
        proposal_id: Uuid,
        nullifier: &str,
        now: Instant,
    ) -> Result<(), RateLimitRejection> {
        let mut state = self.state.lock().expect("rate limiter mutex");
        self.maintain(&mut state, now);

        let key = format!("{proposal_id}:{nullifier}");
        if !state.nullifiers.contains_key(&key) && state.nullifiers.len() >= self.config.max_entries
        {
            let ttl = self.config.nullifier_ttl;
            state
                .nullifiers
                .retain(|_, b| now.saturating_duration_since(b.last_seen) < ttl);
            if state.nullifiers.len() >= self.config.max_entries {
                return Err(RateLimitRejection {
                    layer: RateLimitLayer::Edge,
                    retry_after_sec: 1,
                });
            }
        }

        let bucket = state
            .nullifiers
            .entry(key)
            .or_insert_with(|| TokenBucket::new(self.config.nullifier_burst, now));

        bucket
            .try_consume(
                self.config.nullifier_burst,
                self.config.nullifier_refill_per_sec,
                now,
            )
            .map_err(|retry_after_sec| RateLimitRejection {
                layer: RateLimitLayer::Nullifier,
                retry_after_sec,
            })
    }

    /// Record an invalid ZKP proof and enable exponential backoff once the threshold is reached.
    pub fn record_invalid_zkp(&self, proposal_id: Uuid, subject: &str) {
        self.record_invalid_zkp_at(proposal_id, subject, Instant::now());
    }

    pub fn record_invalid_zkp_at(&self, proposal_id: Uuid, subject: &str, now: Instant) {
        let mut state = self.state.lock().expect("rate limiter mutex");
        self.maintain(&mut state, now);

        let key = hash_penalty_key(&state.salt, proposal_id, subject);
        if !state.zkp_penalties.contains_key(&key)
            && state.zkp_penalties.len() >= self.config.max_entries
        {
            let ttl = self.config.zkp_penalty_ttl;
            state
                .zkp_penalties
                .retain(|_, p| now.saturating_duration_since(p.last_seen) < ttl);
            if state.zkp_penalties.len() >= self.config.max_entries {
                return;
            }
        }

        let entry = state.zkp_penalties.entry(key).or_insert(PenaltyEntry {
            failures: 0,
            blocked_until: None,
            last_seen: now,
        });

        if now.saturating_duration_since(entry.last_seen) >= self.config.zkp_penalty_ttl {
            entry.failures = 0;
            entry.blocked_until = None;
        }

        entry.failures = entry.failures.saturating_add(1);
        entry.last_seen = now;

        if entry.failures >= self.config.zkp_penalty_threshold {
            let backoff_secs = compute_backoff_secs(
                entry.failures,
                self.config.zkp_penalty_threshold,
                self.config.zkp_penalty_base_sec,
                self.config.zkp_penalty_max_sec,
            );
            entry.blocked_until = Some(now + Duration::from_secs(backoff_secs));
        }
    }

    /// Full pre-flight check before touching storage or the ZKP pool: L1 -> L3 -> L2.
    pub fn check_ballot_request(
        &self,
        proposal_id: Uuid,
        nullifier: &str,
    ) -> Result<(), RateLimitRejection> {
        self.check_edge()?;
        self.check_zkp_penalty(proposal_id, nullifier)?;
        self.check_nullifier(proposal_id, nullifier)?;
        Ok(())
    }

    #[cfg(test)]
    fn entry_counts(&self) -> (usize, usize) {
        let state = self.state.lock().expect("rate limiter mutex");
        (state.nullifiers.len(), state.zkp_penalties.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::logging::sanitized_request_logger;
    use crate::crypto::zkp::verify_zkp_isolated;
    use crate::error::ApiError;
    use axum::{
        extract::{Path, State},
        http::StatusCode,
        middleware,
        routing::post,
        Json, Router,
    };
    use serde_json::{json, Value};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Semaphore;

    #[derive(Clone)]
    struct TestCtx {
        limiter: Arc<RateLimiter>,
        zkp_pool: Arc<rayon::ThreadPool>,
        zkp_permits: Arc<Semaphore>,
    }

    async fn test_submit(
        State(ctx): State<TestCtx>,
        Path(proposal_id): Path<Uuid>,
        Json(body): Json<Value>,
    ) -> Result<(StatusCode, Json<Value>), ApiError> {
        let nullifier = body["nullifier"].as_str().unwrap_or_default().to_owned();
        let proof_hex = body["zkp_proof_hex"].as_str().unwrap_or_default().to_owned();

        ctx.limiter
            .check_ballot_request(proposal_id, &nullifier)
            .map_err(ApiError::RateLimited)?;

        if let Err(err) = verify_zkp_isolated(
            ctx.zkp_pool.clone(),
            ctx.zkp_permits.clone(),
            proposal_id,
            nullifier.clone(),
            proof_hex,
        )
        .await
        {
            if matches!(err, ApiError::InvalidZkp) {
                ctx.limiter.record_invalid_zkp(proposal_id, &nullifier);
            }
            return Err(err);
        }

        Ok((StatusCode::CREATED, Json(json!({ "ok": true }))))
    }

    async fn send_json_post(port: u16, path: &str, body: &Value) -> (u16, String, Value) {
        let payload = serde_json::to_string(body).expect("serialize body");
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect test server");
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        stream.write_all(req.as_bytes()).await.expect("write req");
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.expect("read resp");

        let (head, body_str) = raw.split_once("\r\n\r\n").expect("http split");
        let status: u16 = head
            .lines()
            .next()
            .expect("status line")
            .split_whitespace()
            .nth(1)
            .expect("status code")
            .parse()
            .expect("numeric status");
        let json_body: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
        (status, head.to_owned(), json_body)
    }

    #[tokio::test]
    async fn integration_three_tier_rate_limiting() {
        let limiter = Arc::new(RateLimiter::new(RateLimitConfig::default()));
        let zkp_pool = Arc::new(
            rayon::ThreadPoolBuilder::new()
                .num_threads(2)
                .build()
                .expect("zkp pool"),
        );
        let ctx = TestCtx {
            limiter,
            zkp_pool,
            zkp_permits: Arc::new(Semaphore::new(16)),
        };

        let app = Router::new()
            .route("/v1/proposals/:id/ballots", post(test_submit))
            .layer(middleware::from_fn(sanitized_request_logger))
            .with_state(ctx);

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind listener");
        let port = listener.local_addr().expect("local addr").port();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let proposal_id = Uuid::new_v4();
        let path = format!("/v1/proposals/{proposal_id}/ballots");

        // 1. Burst with distinct nullifiers passes without broad 429s (NAT/CGNAT friendly).
        for i in 0..25 {
            let (status, _, _) = send_json_post(
                port,
                &path,
                &json!({ "nullifier": format!("user-n-{i}"), "zkp_proof_hex": "aa" }),
            )
            .await;
            assert_eq!(status, 201, "distinct nullifier #{i} should succeed");
        }

        // 2. Rapid retries for one nullifier trigger 429 (L2_NULLIFIER) + Retry-After.
        let mut l2_hit = None;
        for _ in 0..10 {
            let (status, head, body) = send_json_post(
                port,
                &path,
                &json!({ "nullifier": "flood-nullifier", "zkp_proof_hex": "aa" }),
            )
            .await;
            if status == 429 {
                l2_hit = Some((head, body));
                break;
            }
            assert_eq!(status, 201);
        }
        let (l2_head, l2_body) = l2_hit.expect("expected L2_NULLIFIER 429");
        assert!(
            l2_head.to_ascii_lowercase().contains("retry-after:"),
            "missing Retry-After header: {l2_head}"
        );
        assert_eq!(l2_body["code"], "RATE_LIMITED");
        assert_eq!(l2_body["layer"], "L2_NULLIFIER");
        assert!(l2_body["retry_after_sec"].as_u64().unwrap_or(0) >= 1);

        // 3. Repeated invalid ZKP proofs trigger L3_ZKP_PENALTY + Retry-After.
        for attempt in 1..=3 {
            let (status, _, _) = send_json_post(
                port,
                &path,
                &json!({ "nullifier": "bad-zkp-nullifier", "zkp_proof_hex": "" }),
            )
            .await;
            assert_eq!(status, 422, "invalid ZKP attempt {attempt} should be 422");
        }
        let (status, l3_head, l3_body) = send_json_post(
            port,
            &path,
            &json!({ "nullifier": "bad-zkp-nullifier", "zkp_proof_hex": "" }),
        )
        .await;
        assert_eq!(status, 429);
        assert!(
            l3_head.to_ascii_lowercase().contains("retry-after:"),
            "missing Retry-After header: {l3_head}"
        );
        assert_eq!(l3_body["code"], "RATE_LIMITED");
        assert_eq!(l3_body["layer"], "L3_ZKP_PENALTY");
        assert!(l3_body["retry_after_sec"].as_u64().unwrap_or(0) >= 1);

        server.abort();
    }

    #[test]
    fn edge_bucket_limits_and_refills() {
        let limiter = RateLimiter::new(RateLimitConfig {
            edge_burst: 2.0,
            edge_refill_per_sec: 1.0,
            ..RateLimitConfig::default()
        });
        let t0 = Instant::now();
        assert!(limiter.check_edge_at(t0).is_ok());
        assert!(limiter.check_edge_at(t0).is_ok());
        let rej = limiter.check_edge_at(t0).expect_err("should rate limit L1");
        assert_eq!(rej.layer, RateLimitLayer::Edge);
        assert!(rej.retry_after_sec >= 1);
        assert!(limiter.check_edge_at(t0 + Duration::from_secs(1)).is_ok());
    }

    #[test]
    fn zkp_penalty_exponential_backoff_caps_at_60s_and_rotates_salt() {
        let limiter = RateLimiter::new(RateLimitConfig {
            zkp_penalty_threshold: 2,
            zkp_penalty_base_sec: 2,
            zkp_penalty_max_sec: 60,
            salt_rotation_interval: Duration::from_secs(300),
            cleanup_every_ops: 2,
            nullifier_ttl: Duration::from_secs(60),
            zkp_penalty_ttl: Duration::from_secs(60),
            ..RateLimitConfig::default()
        });
        let p = Uuid::new_v4();
        let t0 = Instant::now();

        limiter.record_invalid_zkp_at(p, "n-1", t0);
        assert!(limiter.check_zkp_penalty_at(p, "n-1", t0).is_ok());

        limiter.record_invalid_zkp_at(p, "n-1", t0);
        let r1 = limiter
            .check_zkp_penalty_at(p, "n-1", t0)
            .expect_err("threshold reached");
        assert_eq!(r1.layer, RateLimitLayer::ZkpPenalty);
        assert_eq!(r1.retry_after_sec, 2);

        for _ in 0..10 {
            limiter.record_invalid_zkp_at(p, "n-1", t0);
        }
        let r2 = limiter
            .check_zkp_penalty_at(p, "n-1", t0)
            .expect_err("capped backoff");
        assert_eq!(r2.retry_after_sec, 60);

        // After TTL sweep and salt rotation, old penalty records are cleared.
        let t_rot = t0 + Duration::from_secs(301);
        assert!(limiter.check_zkp_penalty_at(p, "n-1", t_rot).is_ok());
        assert_eq!(limiter.entry_counts().1, 0);
    }

    #[test]
    fn ttl_cleanup_prunes_expired_buckets() {
        let limiter = RateLimiter::new(RateLimitConfig {
            nullifier_ttl: Duration::from_secs(10),
            cleanup_every_ops: 1,
            ..RateLimitConfig::default()
        });
        let p = Uuid::new_v4();
        let t0 = Instant::now();
        limiter.check_nullifier_at(p, "old-nullifier", t0).unwrap();
        assert_eq!(limiter.entry_counts().0, 1);

        limiter
            .check_nullifier_at(p, "fresh-nullifier", t0 + Duration::from_secs(11))
            .unwrap();
        assert_eq!(limiter.entry_counts().0, 1);
    }
}
