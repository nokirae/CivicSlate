use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use sqlx::postgres::PgPoolOptions;
use civic_slate::worker::audit::{
    run_audit_worker, AuditWorkerConfig, Ed25519SnapshotSigner, SnapshotBundle,
    SnapshotPublisher, SnapshotSigner,
};

struct LocalPublisher {
    out_dir: PathBuf,
}

#[async_trait]
impl SnapshotPublisher for LocalPublisher {
    async fn publish_bundle(&self, bundle: &SnapshotBundle) -> Result<(), String> {
        fs::create_dir_all(&self.out_dir).map_err(|e| e.to_string())?;
        let path = self.out_dir.join(format!("snapshot-{}.json", bundle.snapshot_date));
        let json = serde_json::to_string_pretty(bundle).map_err(|e| e.to_string())?;
        fs::write(&path, json).map_err(|e| e.to_string())?;
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@localhost/civic_slate".into());

    let db = PgPoolOptions::new()
        .max_connections(8)
        .connect(&database_url)
        .await?;

    let seed = [7u8; 32];
    let signer: Arc<dyn SnapshotSigner> =
        Arc::new(Ed25519SnapshotSigner::from_seed_bytes("pilot-ed25519-1", &seed));
    println!("PUBKEY_HEX={}", Ed25519SnapshotSigner::from_seed_bytes("pilot-ed25519-1", &seed).verifying_key_hex());

    let publisher: Arc<dyn SnapshotPublisher> = Arc::new(LocalPublisher {
        out_dir: PathBuf::from("./audit_out"),
    });

    let cfg = AuditWorkerConfig {
        worker_id: "local-audit-worker-1".into(),
        poll_interval: Duration::from_millis(500),
        stale_lock_after: Duration::from_secs(60),
        max_attempts: 5,
    };

    let handle = tokio::spawn(run_audit_worker(db, signer, publisher, cfg));
    tokio::time::sleep(Duration::from_secs(3)).await;
    handle.abort();

    Ok(())
}
