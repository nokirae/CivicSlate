use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{json, Value};
use sqlx::PgPool;
use civic_slate::{
    api::{
        self,
        metrics::AppMetrics,
        rate_limit::{RateLimitConfig, RateLimiter},
    },
    crypto::zkp::derive_scoped_nullifier_hex,
    documents::DocumentStore,
    state::AppState,
    store::AppBackend,
    worker::audit::{
        run_audit_worker, AuditWorkerConfig, Ed25519SnapshotSigner, SnapshotBundle,
        SnapshotPublisher, SnapshotSigner,
    },
};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Notify, Semaphore},
    task::JoinSet,
};
use uuid::Uuid;

struct CrashSimPublisher {
    entered: Arc<Notify>,
}

#[async_trait]
impl SnapshotPublisher for CrashSimPublisher {
    async fn publish_bundle(&self, _bundle: &SnapshotBundle) -> Result<(), String> {
        self.entered.notify_one();
        // Simulate a worker hang/crash before PUBLISHED is recorded.
        std::future::pending::<()>().await;
        Ok(())
    }
}

struct FilePublisher {
    out_dir: PathBuf,
}

#[async_trait]
impl SnapshotPublisher for FilePublisher {
    async fn publish_bundle(&self, bundle: &SnapshotBundle) -> Result<(), String> {
        fs::create_dir_all(&self.out_dir).map_err(|e| e.to_string())?;
        let path = self
            .out_dir
            .join(format!("snapshot-{}.json", bundle.snapshot_date));
        let json = serde_json::to_string_pretty(bundle).map_err(|e| e.to_string())?;
        fs::write(&path, json).map_err(|e| e.to_string())?;
        Ok(())
    }
}

async fn http_post_json(
    port: u16,
    path: &str,
    idem_key: Uuid,
    body: &Value,
) -> (u16, Value) {
    let payload = serde_json::to_string(body).expect("serialize body");
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect test API");
    let req = format!(
        "POST {path} HTTP/1.1\r\n\
Host: localhost\r\n\
Content-Type: application/json\r\n\
Content-Length: {}\r\n\
Idempotency-Key: {idem_key}\r\n\
Connection: close\r\n\
\r\n\
{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.expect("write POST");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.expect("read POST");
    parse_http_json(&raw)
}

async fn http_get_json(port: u16, path: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect test API");
    let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await.expect("write GET");
    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.expect("read GET");
    parse_http_json(&raw)
}

fn parse_http_json(raw: &str) -> (u16, Value) {
    let (head, body_str) = raw.split_once("\r\n\r\n").expect("split HTTP response");
    let status: u16 = head
        .lines()
        .next()
        .expect("HTTP status line")
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric status");
    let body: Value = serde_json::from_str(body_str).unwrap_or(Value::Null);
    (status, body)
}

/// End-to-end load and chaos test.
/// Run with a live PostgreSQL instance:
///   DATABASE_URL=postgres://postgres:postgres@localhost/civic_slate \
///   cargo test --test load_and_chaos -- --ignored --nocapture
#[ignore = "requires running PostgreSQL (DATABASE_URL)"]
#[sqlx::test(migrations = "./migrations")]
async fn end_to_end_load_and_worker_restart(pool: PgPool) {
    let now = Utc::now();
    let proposal_id = Uuid::new_v4();
    let snapshot_date = now.date_naive();

    // 1. Insert proposal.
    sqlx::query(
        "INSERT INTO proposals (id, title, summary_short, status, allow_revote, voting_start_at, voting_end_at)
         VALUES ($1, 'Chaos test', 'Line 1\nLine 2\nLine 3', 'VOTING', TRUE, $2, $3)",
    )
    .bind(proposal_id)
    .bind(now - ChronoDuration::hours(1))
    .bind(now + ChronoDuration::hours(2))
    .execute(&pool)
    .await
    .expect("insert proposal");

    let zkp_pool = Arc::new(
        rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .build()
            .expect("zkp pool"),
    );
    let state = AppState {
        backend: AppBackend::Postgres {
            db: pool.clone(),
            audit_db: pool.clone(),
        },
        zkp_pool,
        zkp_permits: Arc::new(Semaphore::new(64)),
        rate_limiter: Arc::new(RateLimiter::new(RateLimitConfig {
            edge_burst: 500.0,
            nullifier_burst: 30.0,
            ..RateLimitConfig::default()
        })),
        metrics: Arc::new(AppMetrics::new()),
        documents: Arc::new(DocumentStore::with_seed_documents()),
    };

    let app = api::build_app(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let port = listener.local_addr().expect("local addr").port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let ballot_path = format!("/v1/proposals/{proposal_id}/ballots");

    // 2. Initial ballot and revote for the main voter.
    let n_main = derive_scoped_nullifier_hex(b"voter-secret-main", proposal_id);
    let idem_seq1 = Uuid::new_v4();
    let body_seq1 = json!({
        "nullifier": n_main,
        "sequence_num": 1,
        "choice": "YES",
        "zkp_proof_hex": "aabbccdd"
    });
    let (s1, r1) = http_post_json(port, &ballot_path, idem_seq1, &body_seq1).await;
    assert_eq!(s1, 201, "initial vote must return 201: {r1}");

    // Replaying the same Idempotency-Key returns the original receipt (200 OK).
    let (s1_replay, r1_replay) = http_post_json(port, &ballot_path, idem_seq1, &body_seq1).await;
    assert_eq!(s1_replay, 200);
    assert_eq!(r1_replay["receipt_hash"], r1["receipt_hash"]);

    // Reusing the same Idempotency-Key with a different body returns 409 Conflict.
    let mut body_tampered = body_seq1.clone();
    body_tampered["choice"] = json!("NO");
    let (s1_conflict, _) = http_post_json(port, &ballot_path, idem_seq1, &body_tampered).await;
    assert_eq!(s1_conflict, 409);

    // Revote (seq 2).
    let (s2, _) = http_post_json(
        port,
        &ballot_path,
        Uuid::new_v4(),
        &json!({
            "nullifier": n_main,
            "sequence_num": 2,
            "choice": "NO",
            "zkp_proof_hex": "aabbccdd"
        }),
    )
    .await;
    assert_eq!(s2, 201);

    // 3. Concurrent requests with the same sequence_num (version race).
    let n_race = derive_scoped_nullifier_hex(b"voter-secret-race", proposal_id);
    let mut race_set = JoinSet::new();
    for _ in 0..8 {
        let path = ballot_path.clone();
        let body = json!({
            "nullifier": n_race,
            "sequence_num": 1,
            "choice": "YES",
            "zkp_proof_hex": "deadbeef"
        });
        race_set.spawn(async move { http_post_json(port, &path, Uuid::new_v4(), &body).await });
    }
    let mut created_count = 0usize;
    let mut conflict_count = 0usize;
    while let Some(res) = race_set.join_next().await {
        let (status, _) = res.expect("race task");
        match status {
            201 => created_count += 1,
            409 => conflict_count += 1,
            other => panic!("unexpected race status {other}"),
        }
    }
    assert_eq!(created_count, 1, "exactly one writer must win seq=1");
    assert_eq!(conflict_count, 7, "all conflicting writers must get 409");

    // 4. Concurrent requests with distinct nullifiers.
    let mut burst_set = JoinSet::new();
    for i in 0..16 {
        let path = ballot_path.clone();
        let n = derive_scoped_nullifier_hex(format!("burst-{i}").as_bytes(), proposal_id);
        let body = json!({
            "nullifier": n,
            "sequence_num": 1,
            "choice": if i % 2 == 0 { "YES" } else { "NO" },
            "zkp_proof_hex": "cafebabe"
        });
        burst_set.spawn(async move { http_post_json(port, &path, Uuid::new_v4(), &body).await });
    }
    while let Some(res) = burst_set.join_next().await {
        let (status, _) = res.expect("burst task");
        assert_eq!(status, 201);
    }

    // 5. Chaos: restart audit_worker while a job is RUNNING in audit_jobs.
    sqlx::query("INSERT INTO audit_jobs (snapshot_date, status) VALUES ($1, 'PENDING')")
        .bind(snapshot_date)
        .execute(&pool)
        .await
        .expect("enqueue audit_job");

    let seed = [7u8; 32];
    let signer_helper = Ed25519SnapshotSigner::from_seed_bytes("pilot-ed25519-1", &seed);
    let pubkey_hex = signer_helper.verifying_key_hex();
    let signer: Arc<dyn SnapshotSigner> = Arc::new(signer_helper);

    let entered = Arc::new(Notify::new());
    let worker1 = tokio::spawn(run_audit_worker(
        pool.clone(),
        signer.clone(),
        Arc::new(CrashSimPublisher {
            entered: entered.clone(),
        }),
        AuditWorkerConfig {
            worker_id: "worker-crash-1".into(),
            poll_interval: Duration::from_millis(50),
            stale_lock_after: Duration::from_secs(30),
            max_attempts: 5,
        },
    ));

    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("worker1 must enter publish_bundle");
    worker1.abort();

    let status_after_crash: String =
        sqlx::query_scalar("SELECT status FROM audit_jobs WHERE snapshot_date = $1")
            .bind(snapshot_date)
            .fetch_one(&pool)
            .await
            .expect("query job after crash");
    assert_eq!(status_after_crash, "RUNNING");

    // Simulate lease expiration on the job queue (do not touch ballots).
    sqlx::query(
        "UPDATE audit_jobs SET locked_at = now() - interval '2 minutes' WHERE snapshot_date = $1",
    )
    .bind(snapshot_date)
    .execute(&pool)
    .await
    .expect("age stale lock");

    let out_dir = std::env::temp_dir().join(format!("civic-slate-chaos-{}", Uuid::new_v4()));
    let worker2 = tokio::spawn(run_audit_worker(
        pool.clone(),
        signer,
        Arc::new(FilePublisher {
            out_dir: out_dir.clone(),
        }),
        AuditWorkerConfig {
            worker_id: "worker-recover-2".into(),
            poll_interval: Duration::from_millis(50),
            stale_lock_after: Duration::from_secs(30),
            max_attempts: 5,
        },
    ));

    let mut completed = false;
    for _ in 0..40 {
        let st: String =
            sqlx::query_scalar("SELECT status FROM audit_jobs WHERE snapshot_date = $1")
                .bind(snapshot_date)
                .fetch_one(&pool)
                .await
                .expect("poll job");
        if st == "COMPLETED" {
            completed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    worker2.abort();
    assert!(completed, "worker2 must reclaim and complete stale job");

    let snapshot_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::bigint FROM audit_snapshots WHERE snapshot_date = $1")
            .bind(snapshot_date)
            .fetch_one(&pool)
            .await
            .expect("count snapshots");
    assert_eq!(snapshot_rows, 1, "must not duplicate audit_snapshots");

    let attempts: i32 =
        sqlx::query_scalar("SELECT attempts FROM audit_jobs WHERE snapshot_date = $1")
            .bind(snapshot_date)
            .fetch_one(&pool)
            .await
            .expect("attempts");
    assert_eq!(attempts, 2);

    // 6. Verify the generated snapshot using the audit_verify CLI with --require-leaves.
    let snap_path = out_dir.join(format!("snapshot-{snapshot_date}.json"));
    let verify_out = Command::new(env!("CARGO_BIN_EXE_audit_verify"))
        .args([
            "--snapshot",
            snap_path.to_str().expect("utf8 path"),
            "--pubkey-hex",
            &pubkey_hex,
            "--require-leaves",
        ])
        .output()
        .expect("run audit_verify");
    assert!(
        verify_out.status.success(),
        "audit_verify failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // 7. Verify /metrics.
    let (ms, metrics) = http_get_json(port, "/metrics").await;
    assert_eq!(ms, 200);
    assert!(metrics["requests"]["status_2xx"].as_u64().unwrap_or(0) >= 19);
    assert!(metrics["requests"]["status_409"].as_u64().unwrap_or(0) >= 8);
    assert_eq!(metrics["audit_jobs_queue"]["total_open"], 0);

    let _ = fs::remove_dir_all(&out_dir);
    server.abort();
}

#[ignore = "requires running PostgreSQL (DATABASE_URL)"]
#[sqlx::test(migrations = "./migrations")]
async fn voting_window_and_revote_rules_enforced(pool: PgPool) {
    let now = Utc::now();
    let draft_id = Uuid::new_v4();
    let expired_id = Uuid::new_v4();
    let no_revote_id = Uuid::new_v4();
    let unknown_id = Uuid::new_v4();

    sqlx::query(
        "INSERT INTO proposals (id, title, summary_short, status, allow_revote)
         VALUES ($1, 'Draft', 's', 'DRAFT', TRUE)",
    )
    .bind(draft_id)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO proposals (id, title, summary_short, status, allow_revote, voting_start_at, voting_end_at)
         VALUES ($1, 'Expired', 's', 'VOTING', TRUE, $2, $3)",
    )
    .bind(expired_id)
    .bind(now - ChronoDuration::hours(3))
    .bind(now - ChronoDuration::minutes(5))
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO proposals (id, title, summary_short, status, allow_revote, voting_start_at, voting_end_at)
         VALUES ($1, 'Single vote', 's', 'VOTING', FALSE, $2, $3)",
    )
    .bind(no_revote_id)
    .bind(now - ChronoDuration::hours(1))
    .bind(now + ChronoDuration::hours(1))
    .execute(&pool)
    .await
    .unwrap();

    let state = AppState {
        backend: AppBackend::Postgres {
            db: pool.clone(),
            audit_db: pool,
        },
        zkp_pool: Arc::new(rayon::ThreadPoolBuilder::new().num_threads(2).build().unwrap()),
        zkp_permits: Arc::new(Semaphore::new(16)),
        rate_limiter: Arc::new(RateLimiter::new(RateLimitConfig::default())),
        metrics: Arc::new(AppMetrics::new()),
        documents: Arc::new(DocumentStore::with_seed_documents()),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, api::build_app(state)).await;
    });

    let vote_body = |proposal_id: Uuid, seq: i32| {
        json!({
            "nullifier": derive_scoped_nullifier_hex(b"policy-test-voter", proposal_id),
            "sequence_num": seq,
            "choice": "YES",
            "zkp_proof_hex": "deadbeef"
        })
    };

    // 1. Unknown proposal -> 404 PROPOSAL_NOT_FOUND.
    let (st, body) = http_post_json(
        port,
        &format!("/v1/proposals/{unknown_id}/ballots"),
        Uuid::new_v4(),
        &vote_body(unknown_id, 1),
    )
    .await;
    assert_eq!(st, 404);
    assert_eq!(body["error"], "PROPOSAL_NOT_FOUND");

    // 2. DRAFT proposal -> 400 VOTING_CLOSED.
    let (st, body) = http_post_json(
        port,
        &format!("/v1/proposals/{draft_id}/ballots"),
        Uuid::new_v4(),
        &vote_body(draft_id, 1),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(body["error"], "VOTING_CLOSED");

    // 3. Expired voting window -> 400 VOTING_CLOSED.
    let (st, body) = http_post_json(
        port,
        &format!("/v1/proposals/{expired_id}/ballots"),
        Uuid::new_v4(),
        &vote_body(expired_id, 1),
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(body["error"], "VOTING_CLOSED");

    // 4. Revoting disabled (allow_revote = FALSE) -> seq 1 succeeds, seq 2 returns 409 REVOTE_DISABLED.
    let (st1, _) = http_post_json(
        port,
        &format!("/v1/proposals/{no_revote_id}/ballots"),
        Uuid::new_v4(),
        &vote_body(no_revote_id, 1),
    )
    .await;
    assert_eq!(st1, 201);

    let (st2, body2) = http_post_json(
        port,
        &format!("/v1/proposals/{no_revote_id}/ballots"),
        Uuid::new_v4(),
        &vote_body(no_revote_id, 2),
    )
    .await;
    assert_eq!(st2, 409);
    assert_eq!(body2["error"], "REVOTE_DISABLED");

    server.abort();
}

#[test]
fn verify_existing_snapshot_via_audit_verify_cli() {
    let output = Command::new(env!("CARGO_BIN_EXE_audit_verify"))
        .args([
            "--snapshot",
            "tests/fixtures/snapshot-2026-12-20.json",
            "--require-leaves",
        ])
        .output()
        .expect("run audit_verify");
    assert!(
        output.status.success(),
        "audit_verify failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("OK: snapshot signature + merkle_root verified (3 leaves)"));
}
