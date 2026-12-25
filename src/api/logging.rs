use crate::api::metrics::AppMetrics;
use axum::{
    extract::{Request, State},
    middleware::Next,
    response::Response,
};
use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;

/// Ephemeral request identifier generated per HTTP request.
/// Never taken from client-supplied headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestId(pub Uuid);

/// Log-safe request outcome label (no PII or request payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestOutcome {
    Accepted,
    IdempotentReplay,
    IdempotencyConflict,
    InvalidIdempotencyKey,
    InvalidPayload,
    ProposalNotFound,
    VotingClosed,
    RevoteDisabled,
    StaleSequence,
    VersionCollision,
    InvalidZkp,
    RateLimited,
    InternalError,
}

impl RequestOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            RequestOutcome::Accepted => "accepted",
            RequestOutcome::IdempotentReplay => "idempotent_replay",
            RequestOutcome::IdempotencyConflict => "idempotency_conflict",
            RequestOutcome::InvalidIdempotencyKey => "invalid_idempotency_key",
            RequestOutcome::InvalidPayload => "invalid_payload",
            RequestOutcome::ProposalNotFound => "proposal_not_found",
            RequestOutcome::VotingClosed => "voting_closed",
            RequestOutcome::RevoteDisabled => "revote_disabled",
            RequestOutcome::StaleSequence => "stale_sequence",
            RequestOutcome::VersionCollision => "version_collision",
            RequestOutcome::InvalidZkp => "invalid_zkp",
            RequestOutcome::RateLimited => "rate_limited",
            RequestOutcome::InternalError => "internal_error",
        }
    }
}

/// Returns the URI path without query parameters or fragments.
pub fn sanitized_path(req: &Request) -> &str {
    let path = req.uri().path();
    path.split(&['?', '#'][..]).next().unwrap_or(path)
}

/// Structured HTTP request logging middleware that omits deanonymizing metadata.
///
/// Logs only: `request_id`, `method`, `path` (without query parameters),
/// `status`, `latency_ms`, and (when set) `outcome`.
///
/// Does not read or log: IP addresses, `X-Forwarded-For`, `X-Real-IP`,
/// `Authorization`, `Cookie`, `User-Agent`, `Idempotency-Key`, query strings,
/// request bodies, or ZKP `proof` values.
pub async fn sanitized_request_logger(req: Request, next: Next) -> Response {
    log_request_inner(req, next, None).await
}

pub async fn sanitized_request_logger_with_metrics(
    State(metrics): State<Arc<AppMetrics>>,
    req: Request,
    next: Next,
) -> Response {
    log_request_inner(req, next, Some(&metrics)).await
}

async fn log_request_inner(
    mut req: Request,
    next: Next,
    metrics: Option<&AppMetrics>,
) -> Response {
    let request_id = Uuid::new_v4();
    req.extensions_mut().insert(RequestId(request_id));

    let method = req.method().as_str().to_owned();
    let path = sanitized_path(&req).to_owned();
    let start = Instant::now();

    let response = next.run(req).await;

    let status = response.status().as_u16();
    let latency_ms = start.elapsed().as_millis() as u64;
    if let Some(m) = metrics {
        m.record_status(status);
    }
    let outcome = response
        .extensions()
        .get::<RequestOutcome>()
        .copied()
        .map(RequestOutcome::as_str);

    if let Some(outcome) = outcome {
        tracing::info!(
            request_id = %request_id,
            method = %method,
            path = %path,
            status,
            latency_ms,
            outcome = %outcome,
            "http_request"
        );
    } else {
        tracing::info!(
            request_id = %request_id,
            method = %method,
            path = %path,
            status,
            latency_ms,
            "http_request"
        );
    }

    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ApiError;
    use axum::{
        http::StatusCode,
        middleware,
        response::IntoResponse,
        routing::post,
        Json, Router,
    };
    use std::io;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    impl BufferWriter {
        fn contents(&self) -> String {
            let guard = self.0.lock().expect("log buffer lock");
            String::from_utf8_lossy(&guard).into_owned()
        }
    }

    struct BufferGuard(Arc<Mutex<Vec<u8>>>);

    impl io::Write for BufferGuard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .expect("log buffer lock")
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for BufferWriter {
        type Writer = BufferGuard;

        fn make_writer(&'a self) -> Self::Writer {
            BufferGuard(self.0.clone())
        }
    }

    async fn send_raw_post(port: u16, target: &str, body: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect test server");
        let req = format!(
            "POST {target} HTTP/1.1\r\n\
Host: localhost\r\n\
Content-Type: application/json\r\n\
Content-Length: {}\r\n\
Authorization: Bearer secret-token\r\n\
X-Forwarded-For: 203.0.113.10\r\n\
X-Real-IP: 198.51.100.77\r\n\
Cookie: session=super-secret-cookie\r\n\
User-Agent: TestBrowser/1.0\r\n\
Idempotency-Key: 550e8400-e29b-41d4-a716-446655440000\r\n\
Connection: close\r\n\
\r\n\
{body}",
            body.len()
        );
        stream.write_all(req.as_bytes()).await.expect("write req");
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.expect("read resp");
        resp
    }

    fn run_with_captured_logs<F, Fut>(f: F) -> String
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()>,
    {
        let writer = BufferWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_writer(writer.clone())
            .finish();

        let writer_out = writer.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build current_thread runtime");

            tracing::subscriber::with_default(subscriber, || {
                rt.block_on(f());
            });
        })
        .join()
        .expect("log test thread");

        writer_out.contents()
    }

    #[test]
    fn logs_never_contain_sensitive_headers_ips_query_or_body() {
        let logs = run_with_captured_logs(|| async {
            let app = Router::new()
                .route(
                    "/v1/proposals/:id/ballots",
                    post(|Json(_body): Json<serde_json::Value>| async {
                        let mut resp = (StatusCode::CREATED, Json(serde_json::json!({"ok": true})))
                            .into_response();
                        resp.extensions_mut().insert(RequestOutcome::Accepted);
                        resp
                    }),
                )
                .layer(middleware::from_fn(sanitized_request_logger));

            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind listener");
            let port = listener.local_addr().expect("local addr").port();

            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            let body = r#"{"nullifier":"secret-nullifier-value","sequence_num":1,"choice":"YES","zkp_proof_hex":"secret-zkp-proof"}"#;
            let resp = send_raw_post(
                port,
                "/v1/proposals/11111111-1111-1111-1111-111111111111/ballots?token=query-secret&ip=203.0.113.10",
                body,
            )
            .await;
            assert!(resp.starts_with("HTTP/1.1 201"));

            server.abort();
        });

        assert!(logs.contains("http_request"), "expected log line: {logs}");
        assert!(logs.contains("request_id="), "expected request_id: {logs}");
        assert!(logs.contains("method=POST"), "expected method: {logs}");
        assert!(
            logs.contains("path=/v1/proposals/11111111-1111-1111-1111-111111111111/ballots"),
            "expected sanitized path: {logs}"
        );
        assert!(logs.contains("status=201"), "expected status: {logs}");
        assert!(logs.contains("latency_ms="), "expected latency_ms: {logs}");
        assert!(
            logs.contains("outcome=accepted"),
            "expected outcome=accepted: {logs}"
        );

        for forbidden in [
            "Bearer secret-token",
            "secret-token",
            "203.0.113.10",
            "198.51.100.77",
            "TestBrowser/1.0",
            "super-secret-cookie",
            "550e8400-e29b-41d4-a716-446655440000",
            "query-secret",
            "secret-nullifier-value",
            "secret-zkp-proof",
            "Authorization",
            "X-Forwarded-For",
            "X-Real-IP",
            "Cookie",
            "User-Agent",
            "Idempotency-Key",
            "127.0.0.1",
        ] {
            assert!(
                !logs.contains(forbidden),
                "log leaked forbidden value '{forbidden}': {logs}"
            );
        }
    }

    #[test]
    fn api_error_outcomes_are_logged_without_leaking_headers() {
        let logs = run_with_captured_logs(|| async {
            let app = Router::new()
                .route("/stale", post(|| async { ApiError::StaleSequence(2) }))
                .route("/zkp", post(|| async { ApiError::InvalidZkp }))
                .route("/busy", post(|| async { ApiError::VerifierBusy }))
                .layer(middleware::from_fn(sanitized_request_logger));

            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind listener");
            let port = listener.local_addr().expect("local addr").port();

            let server = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });

            let r1 = send_raw_post(port, "/stale", "{}").await;
            assert!(r1.starts_with("HTTP/1.1 409"));
            let r2 = send_raw_post(port, "/zkp", "{}").await;
            assert!(r2.starts_with("HTTP/1.1 422"));
            let r3 = send_raw_post(port, "/busy", "{}").await;
            assert!(r3.starts_with("HTTP/1.1 429"));

            server.abort();
        });

        assert!(logs.contains("outcome=stale_sequence"), "logs: {logs}");
        assert!(logs.contains("outcome=invalid_zkp"), "logs: {logs}");
        assert!(logs.contains("outcome=rate_limited"), "logs: {logs}");
        assert!(!logs.contains("secret-token"), "logs: {logs}");
        assert!(!logs.contains("203.0.113.10"), "logs: {logs}");
        assert!(!logs.contains("TestBrowser/1.0"), "logs: {logs}");
    }

    #[test]
    fn sanitized_path_strips_query_and_fragment() {
        let req = Request::builder()
            .uri("/v1/proposals/11111111-1111-1111-1111-111111111111/ballots?secret=1#frag")
            .body(axum::body::Body::empty())
            .expect("build request");
        assert_eq!(
            sanitized_path(&req),
            "/v1/proposals/11111111-1111-1111-1111-111111111111/ballots"
        );
    }
}
