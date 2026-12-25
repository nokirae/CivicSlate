use crate::{
    documents::{DocumentRecord, DocumentSummary, DocumentVersionView},
    state::AppState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde_json::json;

/// `GET /v1/documents` — list read-only versioned charters and governance documents.
pub async fn list_documents(State(state): State<AppState>) -> Json<Vec<DocumentSummary>> {
    Json(state.documents.list_summaries())
}

/// `GET /v1/documents/:id` — fetch one document with its full version history and SHA-256 digests.
pub async fn get_document(State(state): State<AppState>, Path(id): Path<String>) -> Response {
    match state.documents.get_by_id(&id) {
        Some(doc) => (StatusCode::OK, Json::<&DocumentRecord>(doc)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "DOCUMENT_NOT_FOUND",
                "message": "Document not found"
            })),
        )
            .into_response(),
    }
}

/// `GET /v1/documents/:id/versions/:version` — fetch one immutable document revision.
pub async fn get_document_version(
    State(state): State<AppState>,
    Path((id, version)): Path<(String, String)>,
) -> Response {
    match state.documents.get_version(&id, &version) {
        Some(view) => (StatusCode::OK, Json::<DocumentVersionView>(view)).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({
                "error": "DOCUMENT_VERSION_NOT_FOUND",
                "message": "Document version not found"
            })),
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use crate::documents::DocumentStore;

    #[test]
    fn seed_document_versions_are_deterministic() {
        let a = DocumentStore::with_seed_documents();
        let b = DocumentStore::with_seed_documents();
        assert_eq!(a.list_summaries(), b.list_summaries());
        assert_eq!(
            a.get_version("voting-rules", "0.1").unwrap().sha256_hex,
            b.get_version("voting-rules", "0.1").unwrap().sha256_hex
        );
    }
}
