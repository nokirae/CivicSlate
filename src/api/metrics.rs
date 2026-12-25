use crate::{state::AppState, store::AppBackend};
use axum::{extract::State, Json};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Lock-free metrics without PII or high-cardinality labels (no `nullifier`/`proposal_id`).
#[derive(Default)]
pub struct AppMetrics {
    pub status_2xx: AtomicU64,
    pub status_409: AtomicU64,
    pub status_422: AtomicU64,
    pub status_429: AtomicU64,
    pub status_5xx: AtomicU64,
    pub zkp_checks_total: AtomicU64,
    pub zkp_invalid_total: AtomicU64,
    pub zkp_busy_or_timeout_total: AtomicU64,
    zkp_latency_us_sum: AtomicU64,
    zkp_latency_us_max: AtomicU64,
    zkp_latency_count: AtomicU64,
}

#[derive(Debug, Clone, Serialize)]
pub struct MetricsSnapshot {
    pub mode: &'static str,
    pub requests: RequestMetrics,
    pub zkp: ZkpMetrics,
    pub audit_jobs_queue: AuditQueueMetrics,
}

#[derive(Debug, Clone, Serialize)]
pub struct RequestMetrics {
    pub status_2xx: u64,
    pub status_409: u64,
    pub status_422: u64,
    pub status_429: u64,
    pub status_5xx: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ZkpMetrics {
    pub checks_total: u64,
    pub invalid_total: u64,
    pub busy_or_timeout_total: u64,
    pub avg_latency_ms: f64,
    pub max_latency_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditQueueMetrics {
    pub pending: Option<i64>,
    pub running: Option<i64>,
    pub total_open: Option<i64>,
    pub error: Option<&'static str>,
}

impl AppMetrics {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_status(&self, status: u16) {
        match status {
            200..=299 => self.status_2xx.fetch_add(1, Ordering::Relaxed),
            409 => self.status_409.fetch_add(1, Ordering::Relaxed),
            422 => self.status_422.fetch_add(1, Ordering::Relaxed),
            429 => self.status_429.fetch_add(1, Ordering::Relaxed),
            500..=599 => self.status_5xx.fetch_add(1, Ordering::Relaxed),
            _ => return,
        };
    }

    pub fn record_zkp_ok(&self, latency: Duration) {
        let us = latency.as_micros().min(u64::MAX as u128) as u64;
        self.zkp_checks_total.fetch_add(1, Ordering::Relaxed);
        self.zkp_latency_us_sum.fetch_add(us, Ordering::Relaxed);
        self.zkp_latency_count.fetch_add(1, Ordering::Relaxed);
        self.zkp_latency_us_max.fetch_max(us, Ordering::Relaxed);
    }

    pub fn record_zkp_invalid(&self) {
        self.zkp_checks_total.fetch_add(1, Ordering::Relaxed);
        self.zkp_invalid_total.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_zkp_busy_or_timeout(&self) {
        self.zkp_checks_total.fetch_add(1, Ordering::Relaxed);
        self.zkp_busy_or_timeout_total
            .fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self, mode: &'static str, audit_jobs_queue: AuditQueueMetrics) -> MetricsSnapshot {
        let count = self.zkp_latency_count.load(Ordering::Relaxed);
        let sum_us = self.zkp_latency_us_sum.load(Ordering::Relaxed);
        let max_us = self.zkp_latency_us_max.load(Ordering::Relaxed);
        let avg_latency_ms = if count > 0 {
            (sum_us as f64 / count as f64) / 1000.0
        } else {
            0.0
        };

        MetricsSnapshot {
            mode,
            requests: RequestMetrics {
                status_2xx: self.status_2xx.load(Ordering::Relaxed),
                status_409: self.status_409.load(Ordering::Relaxed),
                status_422: self.status_422.load(Ordering::Relaxed),
                status_429: self.status_429.load(Ordering::Relaxed),
                status_5xx: self.status_5xx.load(Ordering::Relaxed),
            },
            zkp: ZkpMetrics {
                checks_total: self.zkp_checks_total.load(Ordering::Relaxed),
                invalid_total: self.zkp_invalid_total.load(Ordering::Relaxed),
                busy_or_timeout_total: self.zkp_busy_or_timeout_total.load(Ordering::Relaxed),
                avg_latency_ms,
                max_latency_ms: max_us as f64 / 1000.0,
            },
            audit_jobs_queue,
        }
    }
}

/// Read `audit_jobs` queue depth from the separate `audit_db` pool in PostgreSQL mode,
/// or return zeros in `memory-demo` mode where no background queue exists.
pub async fn get_metrics(State(state): State<AppState>) -> Json<MetricsSnapshot> {
    let queue = match &state.backend {
        AppBackend::Memory(_) => AuditQueueMetrics {
            pending: Some(0),
            running: Some(0),
            total_open: Some(0),
            error: None,
        },
        AppBackend::Postgres { audit_db, .. } => {
            let queue_res: Result<(i64, i64), sqlx::Error> = sqlx::query_as(
                "SELECT
                    COUNT(*) FILTER (WHERE status = 'PENDING')::bigint,
                    COUNT(*) FILTER (WHERE status = 'RUNNING')::bigint
                 FROM audit_jobs
                 WHERE status IN ('PENDING', 'RUNNING')",
            )
            .fetch_one(audit_db)
            .await;

            match queue_res {
                Ok((pending, running)) => AuditQueueMetrics {
                    pending: Some(pending),
                    running: Some(running),
                    total_open: Some(pending + running),
                    error: None,
                },
                Err(_) => AuditQueueMetrics {
                    pending: None,
                    running: None,
                    total_open: None,
                    error: Some("unavailable"),
                },
            }
        }
    };

    Json(state.metrics.snapshot(state.backend.mode_name(), queue))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_status_buckets_and_zkp_latency() {
        let m = AppMetrics::new();
        m.record_status(200);
        m.record_status(201);
        m.record_status(409);
        m.record_status(422);
        m.record_status(429);
        m.record_status(503);

        m.record_zkp_ok(Duration::from_millis(4));
        m.record_zkp_ok(Duration::from_millis(12));
        m.record_zkp_invalid();
        m.record_zkp_busy_or_timeout();

        let snap = m.snapshot(
            "memory-demo",
            AuditQueueMetrics {
                pending: Some(3),
                running: Some(1),
                total_open: Some(4),
                error: None,
            },
        );

        assert_eq!(snap.mode, "memory-demo");
        assert_eq!(snap.requests.status_2xx, 2);
        assert_eq!(snap.requests.status_409, 1);
        assert_eq!(snap.requests.status_422, 1);
        assert_eq!(snap.requests.status_429, 1);
        assert_eq!(snap.requests.status_5xx, 1);
        assert_eq!(snap.zkp.checks_total, 4);
        assert_eq!(snap.zkp.invalid_total, 1);
        assert_eq!(snap.zkp.busy_or_timeout_total, 1);
        assert!((snap.zkp.avg_latency_ms - 8.0).abs() < 0.01);
        assert!((snap.zkp.max_latency_ms - 12.0).abs() < 0.01);
        assert_eq!(snap.audit_jobs_queue.total_open, Some(4));
    }
}
