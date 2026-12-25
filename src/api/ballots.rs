use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    api::logging::RequestOutcome,
    crypto::zkp::verify_zkp_isolated,
    error::ApiError,
    state::AppState,
    store::{ballot_receipt_hash_hex, AppBackend},
};

#[derive(Debug, Deserialize, Serialize)]
pub struct SubmitBallotRequest {
    pub nullifier: String,
    pub sequence_num: i32,
    pub choice: String,
    pub zkp_proof_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SubmitBallotResponse {
    pub receipt_hash: String,
    pub sequence_num: i32,
    pub submitted_at: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn response_with_outcome(
    status: StatusCode,
    body: SubmitBallotResponse,
    outcome: RequestOutcome,
) -> Response {
    let mut response = (status, Json(body)).into_response();
    response.extensions_mut().insert(outcome);
    response
}

pub async fn submit_ballot(
    State(state): State<AppState>,
    Path(proposal_id): Path<Uuid>,
    headers: HeaderMap,
    Json(payload): Json<SubmitBallotRequest>,
) -> Result<Response, ApiError> {
    // 0. L1 (edge) soft global limit before doing any work.
    state
        .rate_limiter
        .check_edge()
        .map_err(ApiError::RateLimited)?;

    // 1. Cheap input checks: Idempotency-Key and sequence_num.
    let idem_key_str = headers
        .get("Idempotency-Key")
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError::InvalidIdempotencyKey)?;
    let idem_key = Uuid::parse_str(idem_key_str).map_err(|_| ApiError::InvalidIdempotencyKey)?;

    if payload.sequence_num < 1 {
        return Err(ApiError::StaleSequence(payload.sequence_num));
    }
    if payload.nullifier.trim().is_empty() || payload.choice.trim().is_empty() {
        return Err(ApiError::InvalidPayload);
    }

    // 1b. L3 (invalid_zkp_penalty) -> L2 (per_nullifier) before storage or ZKP work.
    state
        .rate_limiter
        .check_zkp_penalty(proposal_id, &payload.nullifier)
        .map_err(ApiError::RateLimited)?;
    state
        .rate_limiter
        .check_nullifier(proposal_id, &payload.nullifier)
        .map_err(ApiError::RateLimited)?;

    let payload_bytes = serde_json::to_vec(&payload).map_err(|_| ApiError::InvalidZkp)?;
    let payload_hash = sha256_hex(&payload_bytes);

    // 2. Check idempotency cache before running the ZKP verifier.
    match &state.backend {
        AppBackend::Memory(mem) => {
            if let Some(stored) =
                mem.check_idempotency(proposal_id, &payload.nullifier, idem_key, &payload_hash)?
            {
                return Ok(response_with_outcome(
                    StatusCode::OK,
                    SubmitBallotResponse {
                        receipt_hash: stored.receipt_hash,
                        sequence_num: stored.sequence_num,
                        submitted_at: stored.submitted_at,
                    },
                    RequestOutcome::IdempotentReplay,
                ));
            }
        }
        AppBackend::Postgres { db, .. } => {
            if let Some((stored_hash, stored_body)) = sqlx::query_as::<_, (String, serde_json::Value)>(
                "SELECT payload_hash_hex, response_body
                 FROM ballot_idempotency_keys
                 WHERE proposal_id = $1 AND nullifier = $2 AND idempotency_key = $3",
            )
            .bind(proposal_id)
            .bind(&payload.nullifier)
            .bind(idem_key)
            .fetch_optional(db)
            .await?
            {
                if stored_hash != payload_hash {
                    return Err(ApiError::IdempotencyConflict);
                }
                let resp: SubmitBallotResponse = serde_json::from_value(stored_body)
                    .map_err(|_| ApiError::IdempotencyConflict)?;
                return Ok(response_with_outcome(
                    StatusCode::OK,
                    resp,
                    RequestOutcome::IdempotentReplay,
                ));
            }
        }
    }

    // 3. Isolated CPU-bound ZKP verification (dev/pilot format stub) before persisting.
    match verify_zkp_isolated(
        state.zkp_pool.clone(),
        state.zkp_permits.clone(),
        proposal_id,
        payload.nullifier.clone(),
        payload.zkp_proof_hex.clone(),
    )
    .await
    {
        Ok(elapsed) => {
            state.metrics.record_zkp_ok(elapsed);
        }
        Err(err) => {
            match err {
                ApiError::InvalidZkp => {
                    state.metrics.record_zkp_invalid();
                    state
                        .rate_limiter
                        .record_invalid_zkp(proposal_id, &payload.nullifier);
                }
                ApiError::VerifierBusy => {
                    state.metrics.record_zkp_busy_or_timeout();
                }
                _ => {}
            }
            return Err(err);
        }
    }

    let submitted_at = Utc::now();

    // 4. Persist ballot with voting window and monotonic sequence_num enforcement.
    match &state.backend {
        AppBackend::Memory(mem) => {
            let stored = mem.insert_ballot(
                proposal_id,
                payload.nullifier,
                payload.sequence_num,
                payload.choice,
                idem_key,
                payload_hash,
                submitted_at,
            )?;
            Ok(response_with_outcome(
                StatusCode::CREATED,
                SubmitBallotResponse {
                    receipt_hash: stored.receipt_hash,
                    sequence_num: stored.sequence_num,
                    submitted_at: stored.submitted_at,
                },
                RequestOutcome::Accepted,
            ))
        }
        AppBackend::Postgres { db, .. } => {
            let mut tx = db.begin().await?;

            let proposal: Option<(
                String,
                bool,
                Option<chrono::DateTime<Utc>>,
                Option<chrono::DateTime<Utc>>,
            )> = sqlx::query_as(
                "SELECT status, allow_revote, voting_start_at, voting_end_at
                 FROM proposals
                 WHERE id = $1",
            )
            .bind(proposal_id)
            .fetch_optional(&mut *tx)
            .await?;

            let Some((status, allow_revote, voting_start_at, voting_end_at)) = proposal else {
                return Err(ApiError::ProposalNotFound);
            };

            let window_open = status == "VOTING"
                && voting_start_at.map_or(true, |start| submitted_at >= start)
                && voting_end_at.map_or(true, |end| submitted_at <= end);
            if !window_open {
                return Err(ApiError::VotingClosed);
            }

            let max_seq: Option<i32> = sqlx::query_scalar(
                "SELECT MAX(sequence_num) FROM ballots WHERE proposal_id = $1 AND nullifier = $2",
            )
            .bind(proposal_id)
            .bind(&payload.nullifier)
            .fetch_one(&mut *tx)
            .await?;

            if let Some(current) = max_seq {
                if !allow_revote {
                    return Err(ApiError::RevoteDisabled);
                }
                if payload.sequence_num <= current {
                    return Err(ApiError::StaleSequence(current));
                }
            }

            let receipt_hash = ballot_receipt_hash_hex(
                proposal_id,
                &payload.nullifier,
                payload.sequence_num,
                &payload.choice,
                submitted_at.timestamp(),
            );

            let insert_res = sqlx::query(
                "INSERT INTO ballots (proposal_id, nullifier, sequence_num, choice, receipt_hash, submitted_at)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(proposal_id)
            .bind(&payload.nullifier)
            .bind(payload.sequence_num)
            .bind(&payload.choice)
            .bind(&receipt_hash)
            .bind(submitted_at)
            .execute(&mut *tx)
            .await;

            if let Err(sqlx::Error::Database(db_err)) = &insert_res {
                if db_err.code().as_deref() == Some("23505") {
                    return Err(ApiError::VersionCollision);
                }
            }
            insert_res?;

            let resp = SubmitBallotResponse {
                receipt_hash,
                sequence_num: payload.sequence_num,
                submitted_at: submitted_at.to_rfc3339(),
            };

            let resp_json = serde_json::to_value(&resp).map_err(|_| ApiError::InvalidPayload)?;

            sqlx::query(
                "INSERT INTO ballot_idempotency_keys
                 (proposal_id, nullifier, idempotency_key, payload_hash_hex, http_status, response_body, expires_at)
                 VALUES ($1, $2, $3, $4, 201, $5, now() + interval '48 hours')",
            )
            .bind(proposal_id)
            .bind(&payload.nullifier)
            .bind(idem_key)
            .bind(&payload_hash)
            .bind(resp_json)
            .execute(&mut *tx)
            .await?;

            tx.commit().await?;

            Ok(response_with_outcome(
                StatusCode::CREATED,
                resp,
                RequestOutcome::Accepted,
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ballot_request_requires_no_identity_secret_or_credential() {
        let json = serde_json::json!({
            "nullifier": "ab".repeat(32),
            "sequence_num": 1,
            "choice": "YES",
            "zkp_proof_hex": "deadbeef"
        });
        let req: SubmitBallotRequest =
            serde_json::from_value(json).expect("must deserialize without PII/credentials");
        assert_eq!(req.sequence_num, 1);
        assert_eq!(req.choice, "YES");
    }
}
