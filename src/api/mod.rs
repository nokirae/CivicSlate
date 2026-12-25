pub mod ballots;
pub mod documents;
pub mod logging;
pub mod metrics;
pub mod rate_limit;
pub mod web;

use crate::state::AppState;
use axum::{
    middleware,
    routing::{get, post},
    Router,
};

pub fn build_app(state: AppState) -> Router {
    let metrics = state.metrics.clone();
    Router::new()
        .route("/", get(web::index))
        .route("/v1/proposals", get(web::list_proposals))
        .route("/v1/documents", get(documents::list_documents))
        .route("/v1/documents/:id", get(documents::get_document))
        .route(
            "/v1/documents/:id/versions/:version",
            get(documents::get_document_version),
        )
        .route("/v1/audit/snapshots", get(web::list_audit_snapshots))
        .route("/v1/audit/receipt/:receipt_hash", get(web::verify_receipt))
        .route("/audit_out/:filename", get(web::get_audit_artifact))
        .route("/v1/proposals/:id/ballots", post(ballots::submit_ballot))
        .route("/metrics", get(metrics::get_metrics))
        .layer(middleware::from_fn_with_state(
            metrics,
            logging::sanitized_request_logger_with_metrics,
        ))
        .with_state(state)
}
