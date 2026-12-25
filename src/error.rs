// src/error.rs
use crate::api::logging::RequestOutcome;
use crate::api::rate_limit::RateLimitRejection;
use axum::{
    http::{header::RETRY_AFTER, HeaderValue, StatusCode},
    response::IntoResponse,
    Json,
};
use serde_json::json;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum ApiError {
    #[error("Missing or invalid Idempotency-Key header")]
    InvalidIdempotencyKey,
    #[error("Invalid ballot payload")]
    InvalidPayload,
    #[error("Proposal not found")]
    ProposalNotFound,
    #[error("Voting window is closed")]
    VotingClosed,
    #[error("Revoting is disabled for this proposal")]
    RevoteDisabled,
    #[error("Idempotency-Key reused with different payload")]
    IdempotencyConflict,
    #[error("Stale sequence_num: {0}")]
    StaleSequence(i32),
    #[error("Version collision for sequence_num")]
    VersionCollision,
    #[error("Invalid ZKP proof")]
    InvalidZkp,
    #[error("Verifier overloaded, retry later")]
    VerifierBusy,
    #[error("Rate limited ({})", .0.layer.as_str())]
    RateLimited(RateLimitRejection),
    #[error("Database error: {0}")]
    Db(#[from] sqlx::Error),
}

impl ApiError {
    pub fn outcome(&self) -> RequestOutcome {
        match self {
            ApiError::InvalidIdempotencyKey => RequestOutcome::InvalidIdempotencyKey,
            ApiError::InvalidPayload => RequestOutcome::InvalidPayload,
            ApiError::ProposalNotFound => RequestOutcome::ProposalNotFound,
            ApiError::VotingClosed => RequestOutcome::VotingClosed,
            ApiError::RevoteDisabled => RequestOutcome::RevoteDisabled,
            ApiError::IdempotencyConflict => RequestOutcome::IdempotencyConflict,
            ApiError::StaleSequence(_) => RequestOutcome::StaleSequence,
            ApiError::VersionCollision => RequestOutcome::VersionCollision,
            ApiError::InvalidZkp => RequestOutcome::InvalidZkp,
            ApiError::VerifierBusy | ApiError::RateLimited(_) => RequestOutcome::RateLimited,
            ApiError::Db(_) => RequestOutcome::InternalError,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> axum::response::Response {
        let outcome = self.outcome();
        if let ApiError::RateLimited(rejection) = self {
            let mut response = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "code": "RATE_LIMITED",
                    "layer": rejection.layer.as_str(),
                    "retry_after_sec": rejection.retry_after_sec
                })),
            )
                .into_response();
            if let Ok(val) = HeaderValue::from_str(&rejection.retry_after_sec.to_string()) {
                response.headers_mut().insert(RETRY_AFTER, val);
            }
            response.extensions_mut().insert(outcome);
            return response;
        }

        let (status, code, public_message) = match &self {
            ApiError::InvalidIdempotencyKey => (
                StatusCode::BAD_REQUEST,
                "INVALID_IDEMPOTENCY_KEY",
                self.to_string(),
            ),
            ApiError::InvalidPayload => {
                (StatusCode::BAD_REQUEST, "INVALID_PAYLOAD", self.to_string())
            }
            ApiError::ProposalNotFound => {
                (StatusCode::NOT_FOUND, "PROPOSAL_NOT_FOUND", self.to_string())
            }
            ApiError::VotingClosed => (StatusCode::BAD_REQUEST, "VOTING_CLOSED", self.to_string()),
            ApiError::RevoteDisabled => {
                (StatusCode::CONFLICT, "REVOTE_DISABLED", self.to_string())
            }
            ApiError::IdempotencyConflict => (
                StatusCode::CONFLICT,
                "IDEMPOTENCY_CONFLICT",
                self.to_string(),
            ),
            ApiError::StaleSequence(_) => {
                (StatusCode::CONFLICT, "STALE_SEQUENCE", self.to_string())
            }
            ApiError::VersionCollision => {
                (StatusCode::CONFLICT, "VERSION_COLLISION", self.to_string())
            }
            ApiError::InvalidZkp => (
                StatusCode::UNPROCESSABLE_ENTITY,
                "INVALID_ZKP",
                self.to_string(),
            ),
            ApiError::VerifierBusy => (
                StatusCode::TOO_MANY_REQUESTS,
                "VERIFIER_BUSY",
                self.to_string(),
            ),
            ApiError::RateLimited(_) => unreachable!("handled above"),
            // Never expose raw database error text (constraints, nullifier values, or schema names) to clients.
            ApiError::Db(_) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "Internal database error".to_string(),
            ),
        };

        let mut response = (
            status,
            Json(json!({ "error": code, "message": public_message })),
        )
            .into_response();
        response.extensions_mut().insert(outcome);
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    #[tokio::test]
    async fn db_error_does_not_leak_internal_details_to_client() {
        let secret_detail = "Key (nullifier)=(super-secret-nullifier-123) already exists";
        let resp = ApiError::Db(sqlx::Error::Protocol(secret_detail.to_string())).into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let body = to_bytes(resp.into_body(), 4096).await.expect("read body");
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("INTERNAL_ERROR"), "body: {text}");
        assert!(text.contains("Internal database error"), "body: {text}");
        assert!(!text.contains(secret_detail), "leaked DB detail: {text}");
        assert!(!text.contains("nullifier"), "leaked column name: {text}");
    }
}
