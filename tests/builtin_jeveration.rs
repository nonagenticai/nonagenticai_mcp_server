//! The jeveration builtin family: wire requests, response parsing into MCP image content,
//! error mapping, configuration refusal and scope gating, over loopback stubs.
//!
//! Every test starts a real axum server on `127.0.0.1:0` and records what the client actually
//! put on the wire (method, path, headers, body). No database, no network, no env mutation:
//! the handler resolves its client through [`Clients`], the same seam the production
//! registration uses with the process environment.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use http_body_util::BodyExt;
use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{Map, Value, json};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

use mcp_server_rs::AppState;
use mcp_server_rs::auth::{LicenceFacts, Principal, Rfc4122Uuid, SubjectKind};
use mcp_server_rs::builtin::jeveration::{self, Client, Clients};
use mcp_server_rs::builtin::scope::{BuiltinCaller, CallerKind, DENIED_MESSAGE};
use mcp_server_rs::builtin::{BuiltinProvider, BuiltinTool, Handler, boxed};
use mcp_server_rs::config::{ExecutionSettings, SourceSettings};
use mcp_server_rs::mcp;

// ── a loopback upstream that routes by (method, path) and records every request ─────────────

type Endpoint = (String, String);
type Routes = Arc<Mutex<HashMap<Endpoint, VecDeque<Reply>>>>;

#[derive(Clone)]
struct Stub {
    routes: Routes,
    requests: Arc<Mutex<Vec<Recorded>>>,
}

#[derive(Clone)]
struct Reply {
    status: StatusCode,
    body: Vec<u8>,
    headers: Vec<(&'static str, &'static str)>,
    delay: Option<Duration>,
}

#[derive(Clone, Debug)]
struct Recorded {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl Stub {
    fn json(&self, method: &str, path: &str, status: StatusCode, body: Value) {
        self.queue(
            method,
            path,
            status,
            serde_json::to_vec(&body).expect("a JSON reply"),
            vec![("content-type", "application/json")],
            None,
        );
    }

    fn raw(
        &self,
        method: &str,
        path: &str,
        status: StatusCode,
        body: &str,
        headers: Vec<(&'static str, &'static str)>,
        delay: Option<Duration>,
    ) {
        self.queue(
            method,
            path,
            status,
            body.as_bytes().to_vec(),
            headers,
            delay,
        );
    }

    fn queue(
        &self,
        method: &str,
        path: &str,
        status: StatusCode,
        body: Vec<u8>,
        headers: Vec<(&'static str, &'static str)>,
        delay: Option<Duration>,
    ) {
        self.routes
            .lock()
            .expect("an unpoisoned stub")
            .entry((method.to_owned(), path.to_owned()))
            .or_default()
            .push_back(Reply {
                status,
                body,
                headers,
                delay,
            });
    }

    fn requests(&self) -> Vec<Recorded> {
        self.requests.lock().expect("an unpoisoned stub").clone()
    }
}

async fn local_server() -> (String, Stub) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a loopback stub");
    let address = listener.local_addr().expect("a loopback address");
    let stub = Stub {
        routes: Arc::default(),
        requests: Arc::default(),
    };
    let app = Router::new().fallback(any(handle)).with_state(stub.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), stub)
}

async fn handle(State(stub): State<Stub>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, 32 * 1024 * 1024)
        .await
        .expect("the request body")
        .to_vec();
    let headers = parts
        .headers
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_owned(), value.to_owned()))
        })
        .collect();
    let key = (
        parts.method.as_str().to_owned(),
        parts.uri.path().to_owned(),
    );
    stub.requests
        .lock()
        .expect("an unpoisoned stub")
        .push(Recorded {
            method: parts.method.as_str().to_owned(),
            path: parts.uri.path().to_owned(),
            headers,
            body,
        });
    let reply = stub
        .routes
        .lock()
        .expect("an unpoisoned stub")
        .get_mut(&key)
        .and_then(VecDeque::pop_front);
    let Some(reply) = reply else {
        let body = serde_json::to_string(&json!({"detail": "not found"})).expect("a JSON body");
        return (StatusCode::NOT_FOUND, body).into_response();
    };
    if let Some(delay) = reply.delay {
        tokio::time::sleep(delay).await;
    }
    let mut response = Response::new(axum::body::Body::from(reply.body));
    *response.status_mut() = reply.status;
    for (name, value) in reply.headers {
        response.headers_mut().insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    response
}

// ── helpers ────────────────────────────────────────────────────────────────────────────────

const TOKEN: &str = "test-bearer-token";

fn args(value: Value) -> Map<String, Value> {
    value.as_object().cloned().expect("an arguments object")
}

fn only(stub: &Stub) -> Recorded {
    let mut requests = stub.requests();
    assert_eq!(requests.len(), 1, "exactly one upstream request");
    requests.pop().expect("one request")
}

fn json_body(request: &Recorded) -> Value {
    serde_json::from_slice(&request.body).expect("a JSON request body")
}

fn header<'a>(request: &'a Recorded, name: &str) -> Option<&'a str> {
    request.headers.get(name).map(String::as_str)
}

fn jeveration_caller() -> BuiltinCaller {
    caller("licence:jeveration", "svc:t:jeveration")
}

fn caller(scope: &str, subject: &str) -> BuiltinCaller {
    BuiltinCaller {
        kind: CallerKind::CarebusLicence,
        subject: subject.to_owned(),
        scope: scope.to_owned(),
        tenant_id: Some("10000000-0000-7000-8000-000000000001".to_owned()),
        license_id: None,
        strata_token: None,
        progress: None,
    }
}

fn provider_with_client(client: Client) -> BuiltinProvider {
    let mut provider = BuiltinProvider::new();
    jeveration::register_with(&mut provider, Clients::pinned(client));
    provider
}

fn provider_for(base: &str) -> BuiltinProvider {
    provider_with_client(Client::new(base, TOKEN))
}

fn fixed_handler(text: &'static str) -> Handler {
    Arc::new(move |_caller: BuiltinCaller, _arguments| {
        boxed(async move { Ok(CallToolResult::success(vec![ContentBlock::text(text)])) })
    })
}

fn empty_schema() -> Map<String, Value> {
    json!({"type": "object", "properties": {}, "additionalProperties": false})
        .as_object()
        .cloned()
        .expect("schema object")
}

// ── text-to-image ──────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn text_to_image_builds_the_request_and_returns_an_image_block() {
    let (base, stub) = local_server().await;
    let png = "iVBORw0KGgo-t2i";
    stub.json(
        "POST",
        "/v1/text-to-image",
        StatusCode::OK,
        json!({
            "image_b64": png,
            "width": 512,
            "height": 512,
            "seed": 42,
            "elapsed_ms": 145.6,
            "cuda": {"allocated": 1}
        }),
    );
    let provider = provider_for(&base);

    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_text_to_image",
            args(json!({"prompt": "a red barn beside a snowy field", "seed": 42})),
        )
        .await;

    assert_eq!(result.is_error, Some(false));
    let request = only(&stub);
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/v1/text-to-image");
    assert_eq!(
        header(&request, "authorization"),
        Some("Bearer test-bearer-token")
    );
    assert_eq!(header(&request, "content-type"), Some("application/json"));
    assert_eq!(
        json_body(&request),
        json!({"prompt": "a red barn beside a snowy field", "seed": 42})
    );

    assert_eq!(result.content.len(), 2);
    let image = result.content[0]
        .as_image()
        .expect("an image content block");
    assert_eq!(image.data, png);
    assert_eq!(image.mime_type, "image/png");
    let text = result.content[1].as_text().expect("a metadata text block");
    let structured = result
        .structured_content
        .clone()
        .expect("structured content");
    assert_eq!(
        structured,
        json!({"width": 512, "height": 512, "seed": 42, "elapsed_ms": 145.6})
    );
    assert_eq!(
        serde_json::from_str::<Value>(&text.text).expect("metadata JSON"),
        structured
    );
    assert!(
        !text.text.contains(png),
        "base64 must not be duplicated in text"
    );
    assert!(!structured.to_string().contains("cuda"));
    assert!(
        result.content[0].as_text().is_none(),
        "the image block is not text"
    );
}

#[tokio::test]
async fn text_to_image_omits_seed_when_not_given() {
    let (base, stub) = local_server().await;
    stub.json(
        "POST",
        "/v1/text-to-image",
        StatusCode::OK,
        json!({
            "image_b64": "AAAA",
            "width": 512,
            "height": 512,
            "seed": 7,
            "elapsed_ms": 10.0
        }),
    );
    let provider = provider_for(&base);
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_text_to_image",
            args(json!({"prompt": "a cat"})),
        )
        .await;
    assert_eq!(result.is_error, Some(false));
    assert_eq!(json_body(&only(&stub)), json!({"prompt": "a cat"}));
}

// ── image-to-image ─────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn image_to_image_builds_the_request_and_keeps_task_metadata() {
    let (base, stub) = local_server().await;
    let png = "iVBORw0KGgo-i2i";
    stub.json(
        "POST",
        "/v1/image-to-image",
        StatusCode::OK,
        json!({
            "image_b64": png,
            "width": 512,
            "height": 512,
            "task": "colorize",
            "seed": 7,
            "elapsed_ms": 3471.9,
            "cuda": {"allocated": 2}
        }),
    );
    let provider = provider_for(&base);
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_image_to_image",
            args(json!({
                "task": "colorize",
                "image_b64": "aW5wdXQ=",
                "caption": "warm afternoon",
                "seed": 7
            })),
        )
        .await;

    assert_eq!(result.is_error, Some(false));
    let request = only(&stub);
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/v1/image-to-image");
    assert_eq!(
        json_body(&request),
        json!({
            "task": "colorize",
            "image_b64": "aW5wdXQ=",
            "caption": "warm afternoon",
            "seed": 7
        })
    );
    let image = result.content[0]
        .as_image()
        .expect("an image content block");
    assert_eq!(image.data, png);
    assert_eq!(image.mime_type, "image/png");
    assert_eq!(
        result.structured_content.clone().expect("structured"),
        json!({
            "width": 512,
            "height": 512,
            "task": "colorize",
            "seed": 7,
            "elapsed_ms": 3471.9
        })
    );
    let text = result.content[1].as_text().expect("a metadata text block");
    assert!(!text.text.contains(png));
}

#[tokio::test]
async fn image_to_image_omits_caption_and_seed_when_not_given() {
    let (base, stub) = local_server().await;
    stub.json(
        "POST",
        "/v1/image-to-image",
        StatusCode::OK,
        json!({
            "image_b64": "AAAA",
            "width": 512,
            "height": 512,
            "task": "anime",
            "seed": 1,
            "elapsed_ms": 1.0
        }),
    );
    let provider = provider_for(&base);
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_image_to_image",
            args(json!({"task": "anime", "image_b64": "aW5wdXQ="})),
        )
        .await;
    assert_eq!(result.is_error, Some(false));
    assert_eq!(
        json_body(&only(&stub)),
        json!({"task": "anime", "image_b64": "aW5wdXQ="})
    );
}

// ── dense ──────────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn dense_returns_three_image_blocks_and_strips_payloads_from_metadata() {
    let (base, stub) = local_server().await;
    stub.json(
        "POST",
        "/v1/dense",
        StatusCode::OK,
        json!({
            "seg_b64": "U0VH",
            "depth_b64": "REVQVEg=",
            "normal_b64": "Tk9STQ==",
            "width": 384,
            "height": 288,
            "classes": ["sky", "road"],
            "nested": {
                "preview_b64": "TkVTVEVE",
                "cuda": {"free": 2},
                "labels": ["sky", {"inner_b64": "SU5ORVI=", "name": "road"}]
            },
            "cuda": {"free": 1}
        }),
    );
    let provider = provider_for(&base);
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_dense",
            args(json!({"image_b64": "aW5wdXQ="})),
        )
        .await;

    assert_eq!(result.is_error, Some(false));
    let request = only(&stub);
    assert_eq!(request.method, "POST");
    assert_eq!(request.path, "/v1/dense");
    assert_eq!(
        header(&request, "authorization"),
        Some("Bearer test-bearer-token")
    );
    assert_eq!(json_body(&request), json!({"image_b64": "aW5wdXQ="}));

    assert_eq!(result.content.len(), 4);
    let expected = [("U0VH", 0), ("REVQVEg=", 1), ("Tk9STQ==", 2)];
    for (data, index) in expected {
        let image = result.content[index]
            .as_image()
            .expect("an image content block");
        assert_eq!(image.data, data);
        assert_eq!(image.mime_type, "image/png");
    }
    let structured = result
        .structured_content
        .clone()
        .expect("structured content");
    assert_eq!(
        structured,
        json!({
            "width": 384,
            "height": 288,
            "classes": ["sky", "road"],
            "nested": {"labels": ["sky", {"name": "road"}]}
        })
    );
    let text = result.content[3].as_text().expect("a metadata text block");
    assert_eq!(
        serde_json::from_str::<Value>(&text.text).expect("metadata JSON"),
        structured
    );
    let rendered = structured.to_string();
    for payload in [
        "U0VH",
        "REVQVEg=",
        "Tk9STQ==",
        "TkVTVEVE",
        "SU5ORVI=",
        "preview_b64",
        "inner_b64",
        "cuda",
    ] {
        assert!(!text.text.contains(payload), "{payload} leaked into text");
        assert!(
            !rendered.contains(payload),
            "{payload} leaked into structured"
        );
    }
}

// ── error mapping ──────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn rate_limit_includes_retry_after_and_classifies_cooldown_without_retrying() {
    let (base, stub) = local_server().await;
    stub.raw(
        "POST",
        "/v1/text-to-image",
        StatusCode::TOO_MANY_REQUESTS,
        r#"{"detail":"cooldown active"}"#,
        vec![("content-type", "application/json"), ("retry-after", "5")],
        None,
    );
    let provider = provider_for(&base);
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_text_to_image",
            args(json!({"prompt": "a cat"})),
        )
        .await;
    assert_eq!(result.is_error, Some(true));
    let text = result.content[0]
        .as_text()
        .expect("error text")
        .text
        .clone();
    assert!(text.starts_with("[retryable] "), "{text}");
    assert!(text.contains("cooldown"), "{text}");
    assert!(text.contains("retry after 5s"), "{text}");
    assert!(
        !text.contains("cooldown active"),
        "upstream body leaked: {text}"
    );
    assert_eq!(stub.requests().len(), 1, "no automatic retry");
}

#[tokio::test]
async fn rate_limit_classifies_busy() {
    let (base, stub) = local_server().await;
    stub.raw(
        "POST",
        "/v1/dense",
        StatusCode::TOO_MANY_REQUESTS,
        r#"{"detail":"busy: request already in flight"}"#,
        vec![("content-type", "application/json"), ("retry-after", "3")],
        None,
    );
    let provider = provider_for(&base);
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_dense",
            args(json!({"image_b64": "aW5wdXQ="})),
        )
        .await;
    assert_eq!(result.is_error, Some(true));
    let text = result.content[0]
        .as_text()
        .expect("error text")
        .text
        .clone();
    assert!(text.starts_with("[retryable] "), "{text}");
    assert!(text.contains("busy"), "{text}");
    assert!(text.contains("retry after 3s"), "{text}");
    assert!(
        !text.contains("request already in flight"),
        "upstream body leaked: {text}"
    );
}

#[tokio::test]
async fn service_unavailable_is_retryable() {
    let (base, stub) = local_server().await;
    stub.json(
        "POST",
        "/v1/text-to-image",
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"detail": "model loading"}),
    );
    let provider = provider_for(&base);
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_text_to_image",
            args(json!({"prompt": "a cat"})),
        )
        .await;
    assert_eq!(result.is_error, Some(true));
    let text = result.content[0]
        .as_text()
        .expect("error text")
        .text
        .clone();
    assert!(text.starts_with("[retryable] "), "{text}");
    assert!(text.contains("unavailable"), "{text}");
    assert!(text.contains("503"), "{text}");
    assert!(
        !text.contains("model loading"),
        "upstream body leaked: {text}"
    );
}

#[tokio::test]
async fn bad_request_and_payload_too_large_are_permanent_invalid_input() {
    let (base, stub) = local_server().await;
    stub.json(
        "POST",
        "/v1/text-to-image",
        StatusCode::BAD_REQUEST,
        json!({"detail": "prompt is empty"}),
    );
    stub.json(
        "POST",
        "/v1/dense",
        StatusCode::PAYLOAD_TOO_LARGE,
        json!({"detail": "body too large"}),
    );
    let provider = provider_for(&base);

    let bad = provider
        .call(
            &jeveration_caller(),
            "jeveration_text_to_image",
            args(json!({"prompt": "a cat"})),
        )
        .await;
    let text = bad.content[0].as_text().expect("error text").text.clone();
    assert!(text.starts_with("[permanent] "), "{text}");
    assert!(text.contains("invalid input"), "{text}");
    assert!(text.contains("400"), "{text}");
    assert!(
        !text.contains("prompt is empty"),
        "upstream body leaked: {text}"
    );

    let large = provider
        .call(
            &jeveration_caller(),
            "jeveration_dense",
            args(json!({"image_b64": "aW5wdXQ="})),
        )
        .await;
    let text = large.content[0].as_text().expect("error text").text.clone();
    assert!(text.starts_with("[permanent] "), "{text}");
    assert!(text.contains("invalid input"), "{text}");
    assert!(text.contains("413"), "{text}");
    assert!(
        !text.contains("body too large"),
        "upstream body leaked: {text}"
    );
}

#[tokio::test]
async fn unauthorized_is_permanent_and_never_leaks_the_token_or_payload() {
    let (base, stub) = local_server().await;
    stub.json(
        "POST",
        "/v1/image-to-image",
        StatusCode::UNAUTHORIZED,
        json!({"detail": "Missing or invalid API key"}),
    );
    let provider = provider_for(&base);
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_image_to_image",
            args(json!({"task": "anime", "image_b64": "c2VjcmV0LWltYWdl"})),
        )
        .await;
    assert_eq!(result.is_error, Some(true));
    let text = result.content[0]
        .as_text()
        .expect("error text")
        .text
        .clone();
    assert!(text.starts_with("[permanent] "), "{text}");
    assert!(text.contains("credentials rejected"), "{text}");
    assert!(!text.contains(TOKEN), "{text}");
    assert!(!text.contains("c2VjcmV0LWltYWdl"), "{text}");
}

#[tokio::test]
async fn network_and_timeout_failures_are_retryable() {
    // A timeout: the stub answers after the client's wall clock.
    let (base, stub) = local_server().await;
    stub.raw(
        "POST",
        "/v1/text-to-image",
        StatusCode::OK,
        "{}",
        vec![("content-type", "application/json")],
        Some(Duration::from_millis(400)),
    );
    let provider = provider_with_client(
        Client::new(base.as_str(), TOKEN).with_timeout(Duration::from_millis(60)),
    );
    let timed_out = provider
        .call(
            &jeveration_caller(),
            "jeveration_text_to_image",
            args(json!({"prompt": "a cat"})),
        )
        .await;
    let text = timed_out.content[0]
        .as_text()
        .expect("error text")
        .text
        .clone();
    assert!(text.starts_with("[retryable] "), "{text}");
    assert!(text.contains("timeout"), "{text}");

    // A refused connection: bind then drop so the port is closed.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a probe port");
    let address = listener.local_addr().expect("probe address");
    drop(listener);
    let refused_provider = provider_for(&format!("http://{address}"));
    let unreachable = refused_provider
        .call(
            &jeveration_caller(),
            "jeveration_text_to_image",
            args(json!({"prompt": "a cat"})),
        )
        .await;
    let text = unreachable.content[0]
        .as_text()
        .expect("error text")
        .text
        .clone();
    assert!(text.starts_with("[retryable] "), "{text}");
    assert!(text.contains("cannot reach Jeveration"), "{text}");
}

#[tokio::test]
async fn non_json_success_is_retryable() {
    let (base, stub) = local_server().await;
    stub.raw(
        "POST",
        "/v1/text-to-image",
        StatusCode::OK,
        "<html>gateway</html>",
        vec![("content-type", "text/html")],
        None,
    );
    let provider = provider_for(&base);
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_text_to_image",
            args(json!({"prompt": "a cat"})),
        )
        .await;
    assert_eq!(result.is_error, Some(true));
    let text = result.content[0]
        .as_text()
        .expect("error text")
        .text
        .clone();
    assert!(text.starts_with("[retryable] "), "{text}");
    assert!(text.contains("non-JSON"), "{text}");
}

// ── configuration, validation and payload limits ───────────────────────────────────────────

#[tokio::test]
async fn missing_configuration_refuses_with_a_permanent_error_and_never_panics() {
    let mut provider = BuiltinProvider::new();
    jeveration::register_with(&mut provider, Clients::from_lookup(|_key| None));
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_text_to_image",
            args(json!({"prompt": "a cat"})),
        )
        .await;
    assert_eq!(result.is_error, Some(true));
    assert_eq!(
        result.content[0].as_text().expect("error text").text,
        "[permanent] JEVERATION_URL is not set on the MCP server"
    );

    let mut provider = BuiltinProvider::new();
    jeveration::register_with(
        &mut provider,
        Clients::from_lookup(|key| match key {
            "JEVERATION_URL" => Some("https://jeveration.example.test".to_owned()),
            _ => None,
        }),
    );
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_dense",
            args(json!({"image_b64": "aW5wdXQ="})),
        )
        .await;
    assert_eq!(result.is_error, Some(true));
    assert_eq!(
        result.content[0].as_text().expect("error text").text,
        "[permanent] JEVERATION_TOKEN is not set on the MCP server"
    );
}

#[tokio::test]
async fn invalid_arguments_are_refused_before_any_upstream_request() {
    let (base, stub) = local_server().await;
    let provider = provider_for(&base);

    let too_long = provider
        .call(
            &jeveration_caller(),
            "jeveration_text_to_image",
            args(json!({"prompt": "x".repeat(4001)})),
        )
        .await;
    assert_eq!(too_long.is_error, Some(true));

    let bad_task = provider
        .call(
            &jeveration_caller(),
            "jeveration_image_to_image",
            args(json!({"task": "bogus", "image_b64": "aW5wdXQ="})),
        )
        .await;
    assert_eq!(bad_task.is_error, Some(true));

    assert!(stub.requests().is_empty(), "no upstream request was sent");

    let client = Client::new("http://127.0.0.1:1", TOKEN);
    let error = jeveration::text_to_image(&client, &"x".repeat(4001), None)
        .await
        .expect_err("direct call refuses a long prompt");
    assert!(error.starts_with("[permanent] "), "{error}");
    let error = jeveration::image_to_image(&client, "bogus", "aW5wdXQ=", None, None)
        .await
        .expect_err("direct call refuses an unknown task");
    assert!(error.starts_with("[permanent] "), "{error}");
}

#[tokio::test]
async fn a_large_base64_image_passes_schema_validation_and_reaches_the_upstream() {
    let (base, stub) = local_server().await;
    stub.json(
        "POST",
        "/v1/image-to-image",
        StatusCode::OK,
        json!({
            "image_b64": "AAAA",
            "width": 512,
            "height": 512,
            "task": "watercolor",
            "seed": 1,
            "elapsed_ms": 1.0
        }),
    );
    let provider = provider_for(&base);
    let image_b64 = "A".repeat(1_500_000);
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_image_to_image",
            args(json!({"task": "watercolor", "image_b64": image_b64.clone()})),
        )
        .await;
    assert_eq!(result.is_error, Some(false), "{result:?}");
    let request = only(&stub);
    let body = json_body(&request);
    assert_eq!(
        body.get("image_b64").and_then(Value::as_str),
        Some(image_b64.as_str())
    );
}

#[tokio::test]
async fn an_oversized_request_body_is_a_permanent_invalid_input_error() {
    let (base, stub) = local_server().await;
    let provider =
        provider_with_client(Client::new(base.as_str(), TOKEN).with_max_request_bytes(16));
    let result = provider
        .call(
            &jeveration_caller(),
            "jeveration_text_to_image",
            args(json!({"prompt": "a prompt long enough to exceed sixteen bytes"})),
        )
        .await;
    assert_eq!(result.is_error, Some(true));
    let text = result.content[0]
        .as_text()
        .expect("error text")
        .text
        .clone();
    assert!(text.starts_with("[permanent] "), "{text}");
    assert!(text.contains("invalid input"), "{text}");
    assert!(text.contains("byte limit"), "{text}");
    assert!(stub.requests().is_empty());
}

// ── the real HTTP transport ─────────────────────────────────────────────────────────────────

async fn inject(State(principal): State<Principal>, mut request: Request, next: Next) -> Response {
    request.extensions_mut().insert(principal);
    next.run(request).await
}

fn app_state() -> AppState {
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(500))
        .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    AppState {
        pool,
        execution_enabled: false,
        license_app_key: None,
        approved_runner_images: Vec::new(),
        platform_tenant_id: Rfc4122Uuid::parse("01900000-0000-7000-8000-00000000f001")
            .expect("platform tenant"),
        catalog_page_size: 10,
        platform: None,
        sources: SourceSettings::default(),
        execution: ExecutionSettings::default(),
    }
}

fn jeveration_principal() -> Principal {
    Principal {
        tenant_id: Rfc4122Uuid::parse("10000000-0000-7000-8000-000000000001")
            .expect("tenant identity"),
        license_id: Rfc4122Uuid::parse("30000000-0000-4000-8000-000000000001")
            .expect("licence identity"),
        subject: "svc:t:jeveration".to_owned(),
        binding_id: None,
        binding_revision: None,
        management: false,
        platform: false,
        licence: Some(LicenceFacts {
            app: "jeveration".to_owned(),
            subject_kind: Some(SubjectKind::Tenant),
        }),
    }
}

#[tokio::test]
async fn a_request_over_four_mib_reaches_the_tool_through_the_http_transport() {
    let (base, stub) = local_server().await;
    stub.json(
        "POST",
        "/v1/image-to-image",
        StatusCode::OK,
        json!({
            "image_b64": "AAAA",
            "width": 512,
            "height": 512,
            "task": "anime",
            "seed": 1,
            "elapsed_ms": 1.0
        }),
    );
    let provider = provider_for(&base);
    let state = app_state();
    let app = Router::new()
        .route_service("/mcp", mcp::service_with_builtin(&state, Some(provider)))
        .layer(from_fn_with_state(jeveration_principal(), inject));

    let image_b64 = "A".repeat(5_000_000);
    let message = json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "jeveration_image_to_image",
            "arguments": {"task": "anime", "image_b64": image_b64}
        }
    });
    let body = serde_json::to_vec(&message).expect("request json");
    assert!(
        body.len() > 4 * 1024 * 1024,
        "the request must exceed rmcp's 4 MiB default"
    );
    let request = axum::http::Request::post("/mcp")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .body(axum::body::Body::from(body))
        .expect("request");
    let response = app.oneshot(request).await.expect("router response");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("response body")
        .to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    let data = text
        .lines()
        .find_map(|line| line.strip_prefix("data:"))
        .map(str::trim)
        .unwrap_or(&text);
    let payload: Value = serde_json::from_str(data).expect("JSON-RPC payload");
    assert_eq!(payload["result"]["isError"], json!(false), "{payload}");
    assert_eq!(
        payload["result"]["content"][0]["data"],
        json!("AAAA"),
        "the tool returned its image block, not a transport 413"
    );
    let request = only(&stub);
    let upstream = json_body(&request);
    assert_eq!(
        upstream["image_b64"].as_str().map(str::len),
        Some(5_000_000)
    );
}

// ── scope gating ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn jeveration_scope_grants_only_the_jeveration_namespace() {
    let (base, stub) = local_server().await;
    stub.json(
        "POST",
        "/v1/text-to-image",
        StatusCode::OK,
        json!({
            "image_b64": "AAAA",
            "width": 512,
            "height": 512,
            "seed": 1,
            "elapsed_ms": 1.0
        }),
    );
    let mut provider = provider_for(&base);
    provider.register(BuiltinTool::new(
        "builder",
        "create_tool",
        "Synthetic builder tool",
        empty_schema(),
        fixed_handler("builder"),
    ));
    provider.register(BuiltinTool::new(
        "crm",
        "verify_customer",
        "Synthetic crm tool",
        empty_schema(),
        fixed_handler("crm"),
    ));

    let jeveration = jeveration_caller();
    let listed: Vec<String> = provider
        .list(&jeveration)
        .into_iter()
        .map(|tool| tool.name.to_string())
        .collect();
    assert_eq!(
        listed,
        [
            "jeveration_dense",
            "jeveration_image_to_image",
            "jeveration_text_to_image"
        ]
    );

    let allowed = provider
        .call(
            &jeveration,
            "jeveration_text_to_image",
            args(json!({"prompt": "a cat"})),
        )
        .await;
    assert_eq!(allowed.is_error, Some(false));

    for denied_tool in ["builder_create_tool", "crm_verify_customer"] {
        let denied = provider.call(&jeveration, denied_tool, Map::new()).await;
        assert_eq!(denied.is_error, Some(true));
        assert_eq!(
            denied.content[0].as_text().expect("denial text").text,
            DENIED_MESSAGE
        );
    }

    // The older scopes do not gain the jeveration namespace, and jeveration does not gain theirs.
    for (scope, subject) in [
        ("licence:care-bus", "svc:t:care-bus"),
        ("licence:mcp", "svc:t:mcp"),
        ("licence:agent", "svc:t:agent"),
    ] {
        let old = caller(scope, subject);
        let names: Vec<String> = provider
            .list(&old)
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect();
        assert!(
            !names.iter().any(|name| name.starts_with("jeveration_")),
            "{scope} listed {names:?}"
        );
        let denied = provider
            .call(&old, "jeveration_dense", args(json!({"image_b64": "AAAA"})))
            .await;
        assert_eq!(denied.is_error, Some(true), "{scope}");
        assert_eq!(
            denied.content[0].as_text().expect("denial text").text,
            DENIED_MESSAGE,
            "{scope}"
        );
    }
    let carebus = caller("licence:care-bus", "svc:t:care-bus");
    let names: Vec<String> = provider
        .list(&carebus)
        .into_iter()
        .map(|tool| tool.name.to_string())
        .collect();
    assert_eq!(names, ["crm_verify_customer"]);
    let mcp = caller("licence:mcp", "svc:t:mcp");
    let names: Vec<String> = provider
        .list(&mcp)
        .into_iter()
        .map(|tool| tool.name.to_string())
        .collect();
    assert_eq!(names, ["builder_create_tool"]);
    let agent = caller("licence:agent", "svc:t:agent");
    assert!(provider.list(&agent).is_empty());
    assert_eq!(
        stub.requests().len(),
        1,
        "only the allowed call reached upstream"
    );
}
