//! The `jeveration` builtin family: text-to-image, image-to-image and dense prediction over
//! the Jeveration image service.
//!
//! The deployment supplies the upstream through `JEVERATION_URL` and `JEVERATION_TOKEN`; when
//! either is unset every tool answers a `[permanent]` error and the server still starts. Every
//! call is one `POST /v1/*` with JSON and bearer authentication. Results carry the PNG bytes as
//! `ContentBlock::Image` (`image/png`) plus a short text block and `structured_content` with the
//! metadata only: the backend's `cuda` object and every `*_b64` payload are stripped, so base64
//! never appears in the text or structured content, and nothing here logs a body, an argument,
//! a result or the token.
//!
//! Failures keep the estate's tool-error contract: `[retryable]` for 429 (including the
//! `Retry-After` seconds and whether the service is cooling down or busy), 503, other 5xx and a
//! timeout/unreachable host; `[permanent]` for 400/413 invalid input, 401 credentials rejected
//! and any other 4xx. Nothing is retried automatically.

use std::sync::Arc;
use std::time::{Duration, Instant};

use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::{Map, Value, json};

use crate::builtin::provider::{BuiltinProvider, BuiltinTool, boxed};

/// The family namespace: its wire names are `jeveration_{function}` and its scope grants
/// exactly this namespace.
pub const NAMESPACE: &str = "jeveration";
/// The image-to-image tasks the backend accepts.
pub const TASKS: &[&str] = &["hed", "depth", "colorize", "anime", "ghibli", "watercolor"];
/// The backend's prompt limit (`/v1/text-to-image`).
pub const MAX_PROMPT_CHARS: usize = 4_000;
/// The backend's request-body limit (24 MiB).
pub const MAX_REQUEST_BYTES: usize = 24 * 1024 * 1024;
/// The bridge's body limit; the response reader stops here (25 MiB).
pub const MAX_RESPONSE_BYTES: usize = 25 * 1024 * 1024;
/// The provider's instance byte allowance for these tools: one call may carry an image's
/// base64 past the default 1 MiB schema-validation bound.
pub const MAX_INPUT_BYTES: usize = 26 * 1024 * 1024;
/// The HTTP client's wall-clock bound: above the bridge's 180 s timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(210);

/// One configured Jeveration upstream. The token is never rendered by [`Debug`].
#[derive(Clone)]
pub struct Client {
    base_url: String,
    token: String,
    timeout: Duration,
    max_request_bytes: usize,
    max_response_bytes: usize,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("base_url", &self.base_url)
            .field("token", &"<redacted>")
            .field("timeout", &self.timeout)
            .field("max_request_bytes", &self.max_request_bytes)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl Client {
    /// A client over an explicit base and bearer token with the deployment's timeout and caps.
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Self {
        let base_url: String = base_url.into();
        Self {
            base_url: base_url.trim().trim_end_matches('/').to_owned(),
            token: token.into(),
            timeout: DEFAULT_TIMEOUT,
            max_request_bytes: MAX_REQUEST_BYTES,
            max_response_bytes: MAX_RESPONSE_BYTES,
        }
    }

    /// Override the wall-clock timeout (tests).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Override the request-body cap (tests).
    pub fn with_max_request_bytes(mut self, bytes: usize) -> Self {
        self.max_request_bytes = bytes;
        self
    }

    /// Override the response-body cap (tests).
    pub fn with_max_response_bytes(mut self, bytes: usize) -> Self {
        self.max_response_bytes = bytes;
        self
    }

    /// The upstream configured by `JEVERATION_URL` and `JEVERATION_TOKEN`. Either missing is
    /// the tool's `[permanent]` refusal, never a panic and never a startup failure.
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// [`Client::from_env`] over a lookup (a map in tests).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let settings = crate::config::JeverationSettings::from_lookup(|key| get(key))
            .map_err(|error| format!("[permanent] {error}"))?;
        let url = settings
            .url
            .ok_or_else(|| "[permanent] JEVERATION_URL is not set on the MCP server".to_owned())?;
        let token = settings.token.ok_or_else(|| {
            "[permanent] JEVERATION_TOKEN is not set on the MCP server".to_owned()
        })?;
        Ok(Self::new(url, token))
    }

    /// `POST path` with a JSON body, mapped to the response JSON or one tool error.
    async fn post_json(&self, path: &str, body: &Value) -> Result<Value, String> {
        let payload = serde_json::to_vec(body).map_err(|error| {
            format!("[permanent] cannot encode the Jeveration request: {error}")
        })?;
        if payload.len() > self.max_request_bytes {
            return Err(format!(
                "[permanent] invalid input: request body is {} bytes, above the {} byte limit",
                payload.len(),
                self.max_request_bytes
            ));
        }
        let http = reqwest::Client::builder()
            .timeout(self.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .map_err(|error| {
                format!("[permanent] cannot build the Jeveration HTTP client: {error}")
            })?;
        let started = Instant::now();
        let request = http
            .post(format!("{}{path}", self.base_url))
            .header(reqwest::header::ACCEPT, "application/json")
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .bearer_auth(&self.token)
            .body(payload);
        let mut response = match request.send().await {
            Ok(response) => response,
            Err(error) => return Err(self.transport_failure(&error, path, started)),
        };
        let status = response.status().as_u16();
        let retry_after = response
            .headers()
            .get(reqwest::header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        if let Some(declared) = response.content_length()
            && declared > self.max_response_bytes as u64
        {
            return Err(format!(
                "[permanent] Jeveration response too large for POST {path} (max {} bytes)",
                self.max_response_bytes
            ));
        }
        let mut response_body = Vec::new();
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    if response_body.len().saturating_add(chunk.len()) > self.max_response_bytes {
                        return Err(format!(
                            "[permanent] Jeveration response too large for POST {path} (max {} bytes)",
                            self.max_response_bytes
                        ));
                    }
                    response_body.extend_from_slice(&chunk);
                }
                Ok(None) => break,
                Err(error) => return Err(self.transport_failure(&error, path, started)),
            }
        }
        if (200..300).contains(&status) {
            return serde_json::from_slice(&response_body)
                .map_err(|_| format!("[retryable] non-JSON answer from POST {path}"));
        }
        Err(map_error(
            status,
            retry_after.as_deref(),
            &response_body,
            path,
        ))
    }

    /// The timeout and transport branches; the token and every payload stay out of the text.
    fn transport_failure(&self, error: &reqwest::Error, path: &str, started: Instant) -> String {
        if error.is_timeout() {
            return format!(
                "[retryable] timeout after {} ms calling POST {path}",
                started.elapsed().as_millis()
            );
        }
        let class = error_class(error);
        tracing::warn!(
            base = %self.base_url,
            method = "POST",
            path = %path,
            class = %class,
            "Jeveration unreachable"
        );
        format!("[retryable] cannot reach Jeveration for POST {path}: {class}")
    }
}

fn error_class(error: &reqwest::Error) -> &'static str {
    if error.is_connect() {
        "ConnectError"
    } else if error.is_body() || error.is_decode() {
        "ReadError"
    } else {
        "TransportError"
    }
}

/// How a tool resolves its client: the deployment environment, or a test lookup/pinned client.
#[derive(Clone)]
pub struct Clients {
    source: ClientSource,
}

#[derive(Clone)]
enum ClientSource {
    Env,
    Lookup(Lookup),
    Pinned(Client),
}

type Lookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

impl Default for Clients {
    fn default() -> Self {
        Self::from_env()
    }
}

impl Clients {
    /// Resolve `JEVERATION_URL` / `JEVERATION_TOKEN` from the process environment on each call.
    pub fn from_env() -> Self {
        Self {
            source: ClientSource::Env,
        }
    }

    /// Resolve from an explicit lookup instead of the process environment (tests).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> Self {
        Self {
            source: ClientSource::Lookup(Arc::new(get)),
        }
    }

    /// Use one explicit client (tests).
    pub fn pinned(client: Client) -> Self {
        Self {
            source: ClientSource::Pinned(client),
        }
    }

    /// The client for one call, or the configuration's `[permanent]` refusal.
    pub fn get(&self) -> Result<Client, String> {
        match &self.source {
            ClientSource::Env => Client::from_env(),
            ClientSource::Lookup(get) => Client::from_lookup(|key| get(key)),
            ClientSource::Pinned(client) => Ok(client.clone()),
        }
    }
}

// ── error mapping ────────────────────────────────────────────────────────────────────────────

fn parse_retry_after(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if let Ok(seconds) = trimmed.parse::<u64>() {
        return Some(seconds);
    }
    let seconds = trimmed.parse::<f64>().ok()?;
    (seconds.is_finite() && seconds >= 0.0).then_some(seconds.ceil() as u64)
}

fn truncate_detail(raw: &str) -> String {
    raw.trim().chars().take(300).collect()
}

/// A bounded upstream error detail, used only to classify a 429 (cooldown vs busy); it is
/// never reflected into the tool error text or the audit details.
fn error_detail(body: &[u8]) -> String {
    if let Ok(value) = serde_json::from_slice::<Value>(body) {
        for key in ["detail", "error", "message"] {
            if let Some(text) = value.get(key).and_then(Value::as_str) {
                return truncate_detail(text);
            }
            if let Some(text) = value
                .get(key)
                .and_then(|inner| inner.get("message"))
                .and_then(Value::as_str)
            {
                return truncate_detail(text);
            }
        }
    }
    truncate_detail(&String::from_utf8_lossy(body))
}

/// Map one non-2xx status to the tool-error contract. The upstream body is never echoed:
/// only fixed text, the status, the path and the `Retry-After` seconds leave this function.
fn map_error(status: u16, retry_after: Option<&str>, body: &[u8], path: &str) -> String {
    match status {
        429 => {
            let lower = error_detail(body).to_ascii_lowercase();
            let kind = if lower.contains("cool") {
                "cooldown"
            } else if lower.contains("busy")
                || lower.contains("in-flight")
                || lower.contains("in flight")
            {
                "busy"
            } else {
                "rate limited"
            };
            let mut text = format!("[retryable] Jeveration {kind} (429 from POST {path})");
            if let Some(seconds) = retry_after.and_then(parse_retry_after) {
                text.push_str(&format!("; retry after {seconds}s"));
            }
            text
        }
        503 => format!("[retryable] 503 unavailable from POST {path}"),
        401 => format!("[permanent] Jeveration credentials rejected (401 from POST {path})"),
        400 | 413 => format!("[permanent] invalid input: {status} from POST {path}"),
        code if (500..600).contains(&code) => format!("[retryable] {code} from POST {path}"),
        code => format!("[permanent] {code} from POST {path}"),
    }
}

// ── arguments and results ────────────────────────────────────────────────────────────────────

fn required_string(arguments: &Map<String, Value>, field: &str) -> Result<String, String> {
    match arguments.get(field) {
        Some(Value::String(text)) => Ok(text.clone()),
        _ => Err(format!("[permanent] invalid {field}: expected a string")),
    }
}

fn optional_string(arguments: &Map<String, Value>, field: &str) -> Result<Option<String>, String> {
    match arguments.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(format!("[permanent] invalid {field}: expected a string")),
    }
}

fn integer_value(value: &Value) -> Option<i64> {
    if let Some(integer) = value.as_i64() {
        return Some(integer);
    }
    if let Some(integer) = value.as_u64() {
        return i64::try_from(integer).ok();
    }
    let float = value.as_f64()?;
    let in_range = (i64::MIN as f64..=i64::MAX as f64).contains(&float);
    (float.is_finite() && float.fract() == 0.0 && in_range).then_some(float as i64)
}

fn optional_seed(arguments: &Map<String, Value>) -> Result<Option<i64>, String> {
    match arguments.get("seed") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => integer_value(value)
            .map(Some)
            .ok_or_else(|| "[permanent] invalid seed: expected an integer".to_owned()),
    }
}

fn validate_task(task: &str) -> Result<(), String> {
    if TASKS.contains(&task) {
        Ok(())
    } else {
        Err(format!(
            "[permanent] invalid task: expected one of {}",
            TASKS.join(", ")
        ))
    }
}

fn validate_prompt(prompt: &str) -> Result<(), String> {
    if prompt.chars().count() > MAX_PROMPT_CHARS {
        Err(format!(
            "[permanent] invalid prompt: at most {MAX_PROMPT_CHARS} characters"
        ))
    } else {
        Ok(())
    }
}

fn validate_image(image_b64: &str) -> Result<(), String> {
    if image_b64.is_empty() {
        Err("[permanent] invalid image_b64: must not be empty".to_owned())
    } else {
        Ok(())
    }
}

/// The response metadata: every backend field except `cuda` and every `*_b64` payload, at any
/// nesting depth.
fn metadata_without_payloads(value: &Value, path: &str) -> Result<Value, String> {
    if !value.is_object() {
        return Err(format!(
            "[retryable] invalid response from POST {path}: expected an object"
        ));
    }
    Ok(strip_payloads(value))
}

fn strip_payloads(value: &Value) -> Value {
    match value {
        Value::Object(fields) => {
            let mut stripped = Map::new();
            for (key, field) in fields {
                if key == "cuda" || key.ends_with("_b64") {
                    continue;
                }
                stripped.insert(key.clone(), strip_payloads(field));
            }
            Value::Object(stripped)
        }
        Value::Array(items) => Value::Array(items.iter().map(strip_payloads).collect()),
        other => other.clone(),
    }
}

fn payload(value: &Value, key: &str, path: &str) -> Result<String, String> {
    match value.get(key) {
        Some(Value::String(text)) if !text.is_empty() => Ok(text.clone()),
        _ => Err(format!(
            "[retryable] invalid response from POST {path}: missing {key}"
        )),
    }
}

fn image_result(
    path: &str,
    value: &Value,
    image_fields: &[&str],
) -> Result<CallToolResult, String> {
    let metadata = metadata_without_payloads(value, path)?;
    let mut content = Vec::with_capacity(image_fields.len() + 1);
    for field in image_fields {
        content.push(ContentBlock::image(
            payload(value, field, path)?,
            "image/png",
        ));
    }
    content.push(ContentBlock::text(metadata.to_string()));
    let mut result = CallToolResult::success(content);
    result.structured_content = Some(metadata);
    Ok(result)
}

// ── tools ────────────────────────────────────────────────────────────────────────────────────

/// `jeveration_text_to_image`: `POST /v1/text-to-image`.
pub async fn text_to_image(
    client: &Client,
    prompt: &str,
    seed: Option<i64>,
) -> Result<CallToolResult, String> {
    validate_prompt(prompt)?;
    let mut body = Map::new();
    body.insert("prompt".to_owned(), Value::String(prompt.to_owned()));
    if let Some(seed) = seed {
        body.insert("seed".to_owned(), Value::from(seed));
    }
    let path = "/v1/text-to-image";
    let value = client.post_json(path, &Value::Object(body)).await?;
    image_result(path, &value, &["image_b64"])
}

/// `jeveration_image_to_image`: `POST /v1/image-to-image`.
pub async fn image_to_image(
    client: &Client,
    task: &str,
    image_b64: &str,
    caption: Option<&str>,
    seed: Option<i64>,
) -> Result<CallToolResult, String> {
    validate_task(task)?;
    validate_image(image_b64)?;
    let mut body = Map::new();
    body.insert("task".to_owned(), Value::String(task.to_owned()));
    body.insert("image_b64".to_owned(), Value::String(image_b64.to_owned()));
    if let Some(caption) = caption {
        body.insert("caption".to_owned(), Value::String(caption.to_owned()));
    }
    if let Some(seed) = seed {
        body.insert("seed".to_owned(), Value::from(seed));
    }
    let path = "/v1/image-to-image";
    let value = client.post_json(path, &Value::Object(body)).await?;
    image_result(path, &value, &["image_b64"])
}

/// `jeveration_dense`: `POST /v1/dense`; three PNG blocks in `seg`, `depth`, `normal` order.
pub async fn dense(client: &Client, image_b64: &str) -> Result<CallToolResult, String> {
    validate_image(image_b64)?;
    let path = "/v1/dense";
    let body = json!({"image_b64": image_b64});
    let value = client.post_json(path, &body).await?;
    image_result(path, &value, &["seg_b64", "depth_b64", "normal_b64"])
}

// ── registration ─────────────────────────────────────────────────────────────────────────────

fn text_to_image_schema() -> Map<String, Value> {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "prompt": {
                "type": "string",
                "maxLength": MAX_PROMPT_CHARS,
                "description": "Text prompt, at most 4000 characters."
            },
            "seed": {
                "type": "integer",
                "description": "Optional deterministic seed."
            }
        },
        "required": ["prompt"]
    })
    .as_object()
    .cloned()
    .expect("the jeveration text_to_image schema is an object")
}

fn image_to_image_schema() -> Map<String, Value> {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "task": {
                "type": "string",
                "enum": ["hed", "depth", "colorize", "anime", "ghibli", "watercolor"],
                "description": "The image-to-image transformation."
            },
            "image_b64": {
                "type": "string",
                "description": "Base64-encoded input image."
            },
            "caption": {
                "type": "string",
                "description": "Optional caption guiding the transformation."
            },
            "seed": {
                "type": "integer",
                "description": "Optional deterministic seed."
            }
        },
        "required": ["task", "image_b64"]
    })
    .as_object()
    .cloned()
    .expect("the jeveration image_to_image schema is an object")
}

fn dense_schema() -> Map<String, Value> {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "image_b64": {
                "type": "string",
                "description": "Base64-encoded input image."
            }
        },
        "required": ["image_b64"]
    })
    .as_object()
    .cloned()
    .expect("the jeveration dense schema is an object")
}

/// Register the `jeveration` family, resolving its upstream from the environment per call.
pub fn register(provider: &mut BuiltinProvider) {
    register_with(provider, Clients::from_env());
}

/// Register the family over an explicit client resolver (the test seam).
pub fn register_with(provider: &mut BuiltinProvider, clients: Clients) {
    let text_clients = clients.clone();
    provider.register(
        BuiltinTool::new(
            NAMESPACE,
            "text_to_image",
            "Generate a 512x512 PNG image from a text prompt with Jeveration. Returns the PNG as \
             image content plus its metadata.",
            text_to_image_schema(),
            Arc::new(move |_caller, arguments| {
                let clients = text_clients.clone();
                boxed(async move {
                    let prompt = required_string(&arguments, "prompt")?;
                    let seed = optional_seed(&arguments)?;
                    let client = clients.get()?;
                    text_to_image(&client, &prompt, seed).await
                })
            }),
        )
        .with_max_instance_bytes(MAX_INPUT_BYTES),
    );

    let image_clients = clients.clone();
    provider.register(
        BuiltinTool::new(
            NAMESPACE,
            "image_to_image",
            "Transform an input image with Jeveration (hed, depth, colorize, anime, ghibli or \
             watercolor). Returns the 512x512 PNG as image content plus its metadata.",
            image_to_image_schema(),
            Arc::new(move |_caller, arguments| {
                let clients = image_clients.clone();
                boxed(async move {
                    let task = required_string(&arguments, "task")?;
                    let image_b64 = required_string(&arguments, "image_b64")?;
                    let caption = optional_string(&arguments, "caption")?;
                    let seed = optional_seed(&arguments)?;
                    let client = clients.get()?;
                    image_to_image(&client, &task, &image_b64, caption.as_deref(), seed).await
                })
            }),
        )
        .with_max_instance_bytes(MAX_INPUT_BYTES),
    );

    let dense_clients = clients;
    provider.register(
        BuiltinTool::new(
            NAMESPACE,
            "dense",
            "Run Jeveration dense prediction on an input image. Returns three PNG image blocks in \
             order (segmentation, depth, normal) plus metadata.",
            dense_schema(),
            Arc::new(move |_caller, arguments| {
                let clients = dense_clients.clone();
                boxed(async move {
                    let image_b64 = required_string(&arguments, "image_b64")?;
                    let client = clients.get()?;
                    dense(&client, &image_b64).await
                })
            }),
        )
        .with_max_instance_bytes(MAX_INPUT_BYTES),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: std::collections::HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        move |key| map.get(key).cloned()
    }

    #[test]
    fn client_requires_both_settings_with_a_permanent_error() {
        let missing_url = Client::from_lookup(lookup(&[("JEVERATION_TOKEN", "t")]))
            .expect_err("missing URL is refused");
        assert_eq!(
            missing_url,
            "[permanent] JEVERATION_URL is not set on the MCP server"
        );
        let missing_token =
            Client::from_lookup(lookup(&[("JEVERATION_URL", "https://j.example.test")]))
                .expect_err("missing token is refused");
        assert_eq!(
            missing_token,
            "[permanent] JEVERATION_TOKEN is not set on the MCP server"
        );
        let client = Client::from_lookup(lookup(&[
            ("JEVERATION_URL", "https://j.example.test/"),
            ("JEVERATION_TOKEN", "test-token"),
        ]))
        .expect("both set");
        assert_eq!(client.base_url, "https://j.example.test");
        assert_eq!(client.timeout, DEFAULT_TIMEOUT);
        assert!(client.timeout >= Duration::from_secs(180));
        assert_eq!(client.max_response_bytes, MAX_RESPONSE_BYTES);
        let debug = format!("{client:?}");
        assert!(debug.contains("<redacted>"));
        assert!(!debug.contains("test-token"));
    }

    #[test]
    fn retry_after_parses_integer_and_fractional_seconds() {
        assert_eq!(parse_retry_after("5"), Some(5));
        assert_eq!(parse_retry_after(" 12 "), Some(12));
        assert_eq!(parse_retry_after("1.2"), Some(2));
        assert_eq!(parse_retry_after("nope"), None);
        assert_eq!(parse_retry_after("-1"), None);
    }

    #[test]
    fn error_mapping_distinguishes_cooldown_and_busy() {
        let cooldown = map_error(
            429,
            Some("5"),
            br#"{"detail":"cooldown active"}"#,
            "/v1/text-to-image",
        );
        assert!(cooldown.starts_with("[retryable] "), "{cooldown}");
        assert!(cooldown.contains("cooldown"), "{cooldown}");
        assert!(cooldown.contains("retry after 5s"), "{cooldown}");

        let busy = map_error(
            429,
            Some("2"),
            br#"{"detail":"request already in flight"}"#,
            "/v1/dense",
        );
        assert!(busy.starts_with("[retryable] "), "{busy}");
        assert!(busy.contains("busy"), "{busy}");
        assert!(busy.contains("retry after 2s"), "{busy}");
    }
}
