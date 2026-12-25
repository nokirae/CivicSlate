use civic_slate::{
    api::{
        self,
        metrics::AppMetrics,
        rate_limit::{RateLimitConfig, RateLimiter},
    },
    documents::DocumentStore,
    state::AppState,
    store::{AppBackend, MemoryStore},
};
use sqlx::postgres::PgPoolOptions;
use std::env;
use std::sync::Arc;
use tokio::sync::Semaphore;

fn print_usage() {
    println!(
        "CivicSlate (experimental network democracy base)\n\
         \n\
         Usage:\n\
           civic-slate [--demo | --postgres]\n\
         \n\
         Environment variables:\n\
           BIND_ADDR           Bind address (default: 127.0.0.1:8080)\n\
           CIVIC_SLATE_MODE    demo | postgres (default: postgres if DATABASE_URL is set, else demo)\n\
           DATABASE_URL        PostgreSQL connection string (enables persistent + audit_worker flow)\n\
           AUDIT_DATABASE_URL  Optional separate pool URL for audit reads and /metrics"
    );
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let mut forced_mode: Option<&str> = None;
    for arg in env::args().skip(1) {
        match arg.as_str() {
            "--demo" => forced_mode = Some("demo"),
            "--postgres" => forced_mode = Some("postgres"),
            "-h" | "--help" => {
                print_usage();
                return Ok(());
            }
            other => {
                eprintln!("Unknown argument: {other}");
                print_usage();
                std::process::exit(2);
            }
        }
    }

    let env_mode = env::var("CIVIC_SLATE_MODE").ok();
    let database_url_env = env::var("DATABASE_URL").ok().filter(|s| !s.trim().is_empty());

    let use_postgres = match forced_mode.or(env_mode.as_deref()) {
        Some("postgres") => true,
        Some("demo") => false,
        Some(other) => {
            eprintln!("Invalid CIVIC_SLATE_MODE '{other}'. Use 'demo' or 'postgres'.");
            std::process::exit(2);
        }
        None => database_url_env.is_some(),
    };

    let bind_addr = env::var("BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".to_string());
    let documents = Arc::new(DocumentStore::with_seed_documents());

    let backend = if use_postgres {
        let database_url = database_url_env
            .unwrap_or_else(|| "postgres://postgres:postgres@localhost/civic_slate".into());
        let audit_database_url =
            env::var("AUDIT_DATABASE_URL").unwrap_or_else(|_| database_url.clone());

        let db = PgPoolOptions::new()
            .max_connections(32)
            .connect(&database_url)
            .await?;

        // Separate pool for audit reads and monitoring so ballot writes are not starved.
        let audit_db = PgPoolOptions::new()
            .max_connections(8)
            .connect(&audit_database_url)
            .await?;

        AppBackend::Postgres { db, audit_db }
    } else {
        let mem = Arc::new(MemoryStore::with_demo_data());
        let (proposals, ballots, snapshots) = mem.counts();
        println!("CivicSlate starting in zero-setup DEMO mode (in-memory, resets on exit)");
        println!("  Seeded proposals: {proposals}, ballots: {ballots}, snapshots: {snapshots}");
        println!("  Read-only charters/documents: {} (SHA-256 verified)", documents.len());
        println!("  Sample verifiable receipt_hash: {}", mem.sample_receipt_hash());
        println!("  Notice: ZKP verification is a format stub. No PII/KYC/credential issuance exists.");
        println!("  To use PostgreSQL: set DATABASE_URL=postgres://... and re-run.");
        AppBackend::Memory(mem)
    };

    let zkp_pool = Arc::new(
        rayon::ThreadPoolBuilder::new()
            .num_threads(4)
            .thread_name(|i| format!("zkp-worker-{i}"))
            .build()?,
    );

    let mode = backend.mode_name();
    let state = AppState {
        backend,
        zkp_pool,
        zkp_permits: Arc::new(Semaphore::new(64)),
        rate_limiter: Arc::new(RateLimiter::new(RateLimitConfig::default())),
        metrics: Arc::new(AppMetrics::new()),
        documents,
    };

    let app = api::build_app(state);

    let listener = tokio::net::TcpListener::bind(&bind_addr).await?;
    tracing::info!(mode = %mode, addr = %bind_addr, "CivicSlate API listening");
    axum::serve(listener, app).await?;

    Ok(())
}
