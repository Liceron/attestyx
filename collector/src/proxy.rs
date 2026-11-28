//! Pass-through recording proxy.
//!
//! Rules (a proxy that breaks an agent once gets uninstalled):
//! * Forward every method, path and query string; never answer 404 for an
//!   unknown path, just pass it to the provider.
//! * Stream responses chunk by chunk as they arrive; the recorder only gets
//!   a copy (tee).
//! * Bytes pass through verbatim, including compressed bodies.
//! * Upstream errors (4xx/429/5xx) are passed through untouched.
//! * The one exception to pass-through: in policy block mode, a request that
//!   loads a denied skill / plugin / MCP server is answered locally.
//! * Recording is fire-and-forget: storage problems never fail a request.
//! * If the client disconnects, the upstream stream is dropped (cancelled)
//!   and the partial exchange is still recorded.
//! * Credentials are never stored.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use anyhow::Result;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use bytes::Bytes;
use futures_util::Stream;

use crate::config::Identity;
use crate::store::{ExchangeRecord, PolicyBlock, Recorder};
use crate::{codec, extract, policy, routes};

/// Path the proxy answers itself, used by `attestyx wrap` to detect a running
/// instance. Chosen so it can never collide with a provider API path.
pub const HEALTH_PATH: &str = "/__attestyx/health";

#[derive(Clone)]
struct AppState {
    client: reqwest::Client,
    recorder: Recorder,
    identity: Arc<Identity>,
}

pub fn build_client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        // Connect timeout only: model streams with long thinking can run for
        // many minutes and must not be cut off.
        .connect_timeout(Duration::from_secs(15))
        .pool_idle_timeout(Duration::from_secs(90))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

pub fn router(recorder: Recorder) -> Result<Router> {
    let state = AppState {
        client: build_client()?,
        recorder,
        identity: Arc::new(Identity::detect()),
    };
    Ok(Router::new()
        .route(HEALTH_PATH, get(health))
        .fallback(forward)
        .with_state(state))
}

/// Bind on loopback only. Returns the bound address (useful with port 0).
pub async fn bind(port: u16) -> Result<tokio::net::TcpListener> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    Ok(tokio::net::TcpListener::bind(addr).await?)
}

pub async fn serve(listener: tokio::net::TcpListener, recorder: Recorder) -> Result<()> {
    let app = router(recorder)?;
    axum::serve(listener, app).await?;
    Ok(())
}

async fn health() -> impl IntoResponse {
    axum::Json(serde_json::json!({ "service": "attestyx", "version": env!("CARGO_PKG_VERSION") }))
}

/// Hop-by-hop headers (RFC 9110 §7.6.1) plus ones the HTTP client sets itself.
fn is_hop_header(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "host"
            | "content-length"
    )
}

fn is_secret_header(name: &str) -> bool {
    matches!(
        name,
        "authorization"
            | "x-api-key"
            | "api-key"
            | "x-goog-api-key"
            | "cookie"
            | "set-cookie"
            | "proxy-authorization"
    )
}

/// Headers as JSON with credentials replaced, for storage.
fn redacted_headers(headers: &HeaderMap) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for (name, value) in headers {
        let key = name.as_str().to_string();
        let val = if is_secret_header(name.as_str()) {
            "[REDACTED]".to_string()
        } else {
            String::from_utf8_lossy(value.as_bytes()).into_owned()
        };
        match map.get_mut(&key) {
            Some(serde_json::Value::String(existing)) => {
                existing.push_str(", ");
                existing.push_str(&val);
            }
            _ => {
                map.insert(key, serde_json::Value::String(val));
            }
        }
    }
    serde_json::Value::Object(map)
}

/// Which credential style a request uses (never the values). Used only to
/// choose among fixed upstreams for the `/codex` and `/auto` routes.
fn auth_hints(headers: &HeaderMap) -> routes::AuthHints {
    let bearer = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    routes::AuthHints {
        // ChatGPT login: account header and/or a JWT bearer (API keys are `sk-...`).
        chatgpt: headers.contains_key("chatgpt-account-id") || bearer.starts_with("eyJ"),
        anthropic: headers.contains_key("x-api-key")
            || headers.contains_key("anthropic-version")
            || bearer.starts_with("sk-ant-"),
        google: headers.contains_key("x-goog-api-key"),
        has_credentials: ["authorization", "x-api-key", "api-key", "x-goog-api-key", "cookie", "proxy-authorization"]
            .iter()
            .any(|h| headers.contains_key(*h)),
        client: routes::client_provider(
            headers.get("user-agent").and_then(|v| v.to_str().ok()).unwrap_or(""),
            headers.contains_key("copilot-integration-id"),
            headers.contains_key("anthropic-version"),
        ),
    }
}

fn header_str(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string)
}

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

async fn forward(State(st): State<AppState>, req: Request) -> Response {
    let started = Instant::now();
    let started_at = now_rfc3339();
    let id = uuid::Uuid::new_v4().to_string();

    let (parts, body) = req.into_parts();
    let route = match routes::resolve(parts.uri.path(), auth_hints(&parts.headers)) {
        Ok(r) => r,
        Err(routes::Unroutable) => {
            // Never guess: forwarding to the wrong provider would hand that
            // provider the client's credentials. Record the refusal.
            let ua = header_str(&parts.headers, "user-agent").unwrap_or_default();
            tracing::warn!(path = %parts.uri.path(), user_agent = %ua, "refused unroutable request (no provider prefix, unknown client)");
            let rec = ExchangeRecord {
                id,
                started_at,
                ended_at: now_rfc3339(),
                duration_ms: started.elapsed().as_millis() as i64,
                provider: "unroutable",
                method: parts.method.to_string(),
                path: parts.uri.path().to_string(),
                status: Some(StatusCode::MISDIRECTED_REQUEST.as_u16()),
                complete: true,
                error: Some("refused: no provider prefix and client not recognised".into()),
                upstream_request_id: None,
                req_headers: redacted_headers(&parts.headers),
                resp_headers: serde_json::Value::Null,
                req_encoding: None,
                resp_encoding: None,
                req_body: Bytes::new(),
                resp_body: Vec::new(),
                os_user: st.identity.os_user.clone(),
                host: st.identity.host.clone(),
                policy_block: None,
            };
            st.recorder.record(rec);
            return (
                StatusCode::MISDIRECTED_REQUEST,
                "attestyx proxy: request has no provider prefix and the client is not recognised; not forwarded",
            )
                .into_response();
        }
    };
    let query = parts.uri.query();
    let url = routes::upstream_url(&route, query);
    let stored_path = match query {
        Some(q) if !q.is_empty() => format!("{}?{}", route.upstream_path, routes::redact_query(q)),
        _ => route.upstream_path.clone(),
    };

    let mut base = ExchangeRecord {
        id,
        started_at,
        ended_at: String::new(),
        duration_ms: 0,
        provider: route.provider.as_str(),
        method: parts.method.to_string(),
        path: stored_path,
        status: None,
        complete: false,
        error: None,
        upstream_request_id: None,
        req_headers: redacted_headers(&parts.headers),
        resp_headers: serde_json::Value::Null,
        req_encoding: header_str(&parts.headers, "content-encoding"),
        resp_encoding: None,
        req_body: Bytes::new(),
        resp_body: Vec::new(),
        os_user: st.identity.os_user.clone(),
        host: st.identity.host.clone(),
        policy_block: None,
    };

    // WebSocket upgrades are not supported yet. Make that loud rather than
    // silently mangling the connection.
    if parts.headers.contains_key("upgrade") {
        tracing::warn!(path = %base.path, "websocket upgrade requested; not supported by attestyx proxy");
        finish_error(&st, base, started, "websocket upgrade not supported".into());
        return (StatusCode::NOT_IMPLEMENTED, "attestyx proxy: websocket upgrade not supported").into_response();
    }

    let body_bytes = match axum::body::to_bytes(body, usize::MAX).await {
        Ok(b) => b,
        Err(e) => {
            finish_error(&st, base, started, format!("reading client body: {e}"));
            return (StatusCode::BAD_REQUEST, "attestyx proxy: could not read request body").into_response();
        }
    };
    base.req_body = body_bytes.clone();

    // Block mode: a request that loads a skill / plugin / MCP server the
    // organisation has not approved is answered here and never forwarded.
    if let Some(block) = policy_block(&parts, &route, &base, &body_bytes) {
        let message = policy::block_message(&block.findings);
        tracing::warn!(path = %base.path, "blocked by policy: {message}");
        let body = policy::block_response_body(&route.upstream_path, &message).to_string();
        let status = StatusCode::from_u16(policy::block_status(&route.upstream_path)).unwrap_or(StatusCode::FORBIDDEN);
        base.status = Some(status.as_u16());
        base.complete = true;
        base.error = Some(format!("blocked by attestyx policy v{}", block.version));
        base.resp_headers = serde_json::json!({ "content-type": "application/json", "x-attestyx-blocked": "1" });
        base.resp_encoding = None;
        base.resp_body = body.clone().into_bytes();
        base.policy_block = Some(block);
        base.ended_at = now_rfc3339();
        base.duration_ms = started.elapsed().as_millis() as i64;
        st.recorder.record(base);
        return Response::builder()
            .status(status)
            .header("content-type", "application/json")
            // Anthropic / OpenAI SDKs honour this: show the error, do not retry.
            .header("x-should-retry", "false")
            .header("x-attestyx-blocked", "1")
            .body(Body::from(body))
            .unwrap_or_else(|_| StatusCode::FORBIDDEN.into_response());
    }

    let mut upstream_req = st.client.request(parts.method.clone(), &url);
    for (name, value) in &parts.headers {
        if !is_hop_header(name.as_str()) {
            upstream_req = upstream_req.header(name, value);
        }
    }
    let upstream_req = upstream_req.body(body_bytes);

    let upstream = match upstream_req.send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("upstream request failed: {e}");
            finish_error(&st, base, started, format!("upstream: {e}"));
            return (StatusCode::BAD_GATEWAY, format!("attestyx proxy: upstream unreachable: {e}")).into_response();
        }
    };

    let status = upstream.status();
    let resp_headers = upstream.headers().clone();
    base.status = Some(status.as_u16());
    base.resp_headers = redacted_headers(&resp_headers);
    base.resp_encoding = header_str(&resp_headers, "content-encoding");
    base.upstream_request_id = header_str(&resp_headers, "request-id")
        .or_else(|| header_str(&resp_headers, "x-request-id"));

    // Responses that carry no body by definition: the client never polls the
    // body stream, so record them now instead of reporting a disconnect.
    if parts.method == axum::http::Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        base.complete = true;
        base.ended_at = now_rfc3339();
        base.duration_ms = started.elapsed().as_millis() as i64;
        st.recorder.record(base);
        let mut builder = Response::builder().status(status);
        if let Some(h) = builder.headers_mut() {
            for (name, value) in &resp_headers {
                if !is_hop_header(name.as_str()) || name.as_str() == "content-length" {
                    h.append(HeaderName::from(name), HeaderValue::from(value));
                }
            }
        }
        return builder.body(Body::empty()).unwrap_or_else(|_| StatusCode::BAD_GATEWAY.into_response());
    }

    let tee = TeeStream {
        inner: Box::pin(upstream.bytes_stream()),
        buf: Vec::new(),
        pending: Some(base),
        recorder: st.recorder.clone(),
        started,
    };

    let mut builder = Response::builder().status(status);
    if let Some(h) = builder.headers_mut() {
        for (name, value) in &resp_headers {
            if !is_hop_header(name.as_str()) {
                h.append(HeaderName::from(name), HeaderValue::from(value));
            }
        }
    }
    builder
        .body(Body::from_stream(tee))
        .unwrap_or_else(|_| (StatusCode::BAD_GATEWAY, "attestyx proxy: bad upstream response").into_response())
}

/// Findings that make this request blocked, if the cached policy is in
/// block mode. Anything unknown (no policy, unrecognised agent, body that
/// does not parse) lets the request through: fail open.
fn policy_block(
    parts: &axum::http::request::Parts,
    route: &routes::Route,
    base: &ExchangeRecord,
    body: &Bytes,
) -> Option<PolicyBlock> {
    if parts.method != axum::http::Method::POST || body.is_empty() {
        return None;
    }
    let p = policy::current()?;
    if !p.blocking() {
        return None;
    }
    let agent = extract::agent_from_user_agent(parts.headers.get("user-agent")?.to_str().ok()?)?;
    let decoded = codec::decode(base.req_encoding.as_deref(), body);
    let summary = extract::summarize(base.provider, &route.upstream_path, &decoded, &[])?;
    let findings = policy::evaluate(&p, agent, summary.get("loaded")?);
    (!findings.is_empty()).then_some(PolicyBlock { findings, version: p.version })
}

fn finish_error(st: &AppState, mut rec: ExchangeRecord, started: Instant, err: String) {
    rec.error = Some(err);
    rec.ended_at = now_rfc3339();
    rec.duration_ms = started.elapsed().as_millis() as i64;
    st.recorder.record(rec);
}

type ByteStream = Pin<Box<dyn Stream<Item = reqwest::Result<Bytes>> + Send>>;

/// Passes upstream chunks to the client unchanged while keeping a copy.
/// The record is sent exactly once: at end of stream, on a stream error, or
/// when dropped early (client went away).
struct TeeStream {
    inner: ByteStream,
    buf: Vec<u8>,
    pending: Option<ExchangeRecord>,
    recorder: Recorder,
    started: Instant,
}

impl TeeStream {
    fn finish(&mut self, complete: bool, error: Option<String>) {
        if let Some(mut rec) = self.pending.take() {
            rec.complete = complete;
            if error.is_some() {
                rec.error = error;
            }
            rec.resp_body = std::mem::take(&mut self.buf);
            rec.ended_at = now_rfc3339();
            rec.duration_ms = self.started.elapsed().as_millis() as i64;
            self.recorder.record(rec);
        }
    }
}

impl Stream for TeeStream {
    type Item = reqwest::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.inner.as_mut().poll_next(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                self.buf.extend_from_slice(&chunk);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(e))) => {
                let msg = format!("upstream stream error: {e}");
                self.finish(false, Some(msg));
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                self.finish(true, None);
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for TeeStream {
    fn drop(&mut self) {
        // Still pending means the client disconnected mid-stream.
        self.finish(false, Some("client disconnected before end of stream".into()));
    }
}
