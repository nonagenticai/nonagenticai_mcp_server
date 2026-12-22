//! faq tool: namespace `faq`, so `faq_ask`. strata_rag `POST /api/ask` retrieves and generates,
//! one numbered source per document, with the job's persona passed as `instructions`.
//!
//! A call that carries `_meta.progressToken` streams instead: strata_rag's `/api/ask/stream`
//! frames are forwarded as `notifications/progress` messages (first the retrieval facts, then
//! each content delta), and the tool result is the same object a buffered call returns. That is
//! a non-standard use of the progress channel — its numeric `progress` is only a counter and the
//! `message` carries the JSON chunk — documented in the tool description for the one client that
//! reads it (care-bus). A call without a token is the buffered `/api/ask`, byte for byte.

use std::sync::Arc;

use serde_json::{Map, Value, json};
use tokio::sync::mpsc::UnboundedSender;

use crate::builtin::{BuiltinProvider, BuiltinTool, boxed};

use super::client::{self, ServiceClient};
use super::{schema, success, text_argument};

/// strata_rag's `MAX_QUERY_STORES`: the most stores one query may name in `leaf_ids`.
pub const MAX_LEAF_IDS: usize = 256;

/// strata_rag's `MAX_INSTRUCTIONS_BYTES`: the job persona, not a second corpus.
pub const MAX_INSTRUCTIONS_BYTES: usize = 16 * 1024;

/// strata_rag's `MAX_ANSWER_TOKENS`.
pub const MAX_ANSWER_TOKENS: u32 = 8192;

/// The reference's tool description, line breaks included.
const ASK_DESCRIPTION: &str = "Answer a general question from the knowledge stores, with cited sources.\n\n\
leaf_ids (care-bus sets it, never the model): search exactly these leaf stores instead of routing\n\
from the tenant's root; care-bus passes the stores outside every legal-matter wall. The answer then\n\
carries scope.leaf_ids, the filter applied, which care-bus requires before it uses the answer.";

/// Validate the store filter: 1..=[`MAX_LEAF_IDS`] uuid strings, returned unchanged.
///
/// This runs before the strata_rag client is resolved, exactly as the reference validates the
/// filter before it looks up `STRATA_RAG_URL`, so a bad filter never reaches the network.
pub fn leaf_ids(value: &Value) -> Result<Vec<Value>, String> {
    let Value::Array(items) = value else {
        return Err(format!(
            "[permanent] leaf_ids must be a list of 1-{MAX_LEAF_IDS} store ids"
        ));
    };
    if items.is_empty() || items.len() > MAX_LEAF_IDS {
        return Err(format!(
            "[permanent] leaf_ids must be a list of 1-{MAX_LEAF_IDS} store ids"
        ));
    }
    let mut stores = Vec::with_capacity(items.len());
    for item in items {
        let Value::String(id) = item else {
            return Err("[permanent] leaf_ids must be store uuids".to_owned());
        };
        if uuid::Uuid::parse_str(id).is_err() {
            return Err("[permanent] leaf_ids must be store uuids".to_owned());
        }
        stores.push(Value::String(id.clone()));
    }
    Ok(stores)
}

/// The optional `instructions` argument: a string when given, never anything else.
fn instructions_argument(arguments: &Map<String, Value>) -> Result<Option<String>, String> {
    match arguments.get("instructions") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err("[permanent] instructions must be a string".to_owned()),
    }
}

/// The optional `max_tokens` argument: a positive integer within strata_rag's bound.
fn max_tokens_argument(arguments: &Map<String, Value>) -> Result<Option<u32>, String> {
    match arguments.get("max_tokens") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| (1..=MAX_ANSWER_TOKENS).contains(n))
            .map(Some)
            .ok_or_else(|| {
                format!("[permanent] max_tokens must be between 1 and {MAX_ANSWER_TOKENS}")
            }),
        Some(_) => Err("[permanent] max_tokens must be an integer".to_owned()),
    }
}

/// Answer a general question from the knowledge stores, with cited sources.
///
/// `scope` is the already-validated leaf-store filter: strata_rag searches exactly those leaves
/// instead of routing from the tenant's root, and the answer carries `scope.leaf_ids`, the
/// filter applied, which care-bus requires before it uses the answer.
///
/// `instructions` is the job's persona (care-bus's `preamble`/`actor`/`stance`), forwarded so the
/// answer keeps the job's voice while strata_rag generates it. `max_tokens` bounds the answer.
///
/// `progress` is the caller's partial-output channel when the call carried
/// `_meta.progressToken`: the retrieval facts and then every content delta are forwarded as
/// they arrive (the contract is in the module documentation). `None` reads strata_rag's
/// buffered `/api/ask`.
pub async fn ask(
    service: &ServiceClient,
    question: &str,
    scope: Option<Vec<Value>>,
    instructions: Option<&str>,
    max_tokens: Option<u32>,
    progress: Option<&UnboundedSender<Value>>,
) -> Result<Value, String> {
    let mut body = Map::new();
    body.insert("query".to_owned(), Value::String(question.to_owned()));
    body.insert("route_mode".to_owned(), Value::String("hybrid".to_owned()));
    body.insert("top_k".to_owned(), Value::from(8));
    if let Some(i) = instructions.map(str::trim).filter(|i| !i.is_empty()) {
        if i.len() > MAX_INSTRUCTIONS_BYTES {
            return Err(format!(
                "[permanent] instructions must be at most {MAX_INSTRUCTIONS_BYTES} bytes"
            ));
        }
        body.insert("instructions".to_owned(), Value::String(i.to_owned()));
    }
    if let Some(n) = max_tokens {
        if !(1..=MAX_ANSWER_TOKENS).contains(&n) {
            return Err(format!(
                "[permanent] max_tokens must be between 1 and {MAX_ANSWER_TOKENS}"
            ));
        }
        body.insert("max_tokens".to_owned(), Value::from(n));
    }
    let applied = scope.map(Value::Array);
    if let Some(stores) = &applied {
        body.insert("leaf_ids".to_owned(), stores.clone());
    }
    let answer = match progress {
        Some(progress) => ask_streamed(service, Value::Object(body), progress).await?,
        None => service.post("/api/ask", Value::Object(body)).await?,
    };
    Ok(tool_result(answer, applied))
}

/// The tool's answer object from strata_rag's `AskResponse` — identical whether it came whole
/// from `/api/ask` or as the `done` frame of `/api/ask/stream`.
fn tool_result(answer: Value, applied: Option<Value>) -> Value {
    let (sources, citations) = document_sources(&answer);
    let mut out = Map::new();
    out.insert(
        "answer".to_owned(),
        answer
            .get("answer")
            .cloned()
            .unwrap_or_else(|| Value::String(String::new())),
    );
    out.insert("citations".to_owned(), Value::Array(citations));
    out.insert("sources".to_owned(), Value::Array(sources));
    out.insert(
        "timings_ms".to_owned(),
        answer
            .get("timings_ms")
            .cloned()
            .unwrap_or_else(|| Value::Object(Map::new())),
    );
    if let Some(stores) = applied {
        out.insert("scope".to_owned(), json!({"leaf_ids": stores}));
    }
    Value::Object(out)
}

/// One SSE frame's `event:` and joined `data:` lines.
#[derive(Default)]
struct SseParser {
    buf: Vec<u8>,
    event: String,
    data: String,
}

impl SseParser {
    /// Feed bytes; return every completed frame. Lines frame on `\n` (a UTF-8 continuation byte
    /// is never `0x0a`); a blank line dispatches; other fields are ignored.
    fn push(&mut self, bytes: &[u8]) -> Vec<(String, String)> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        while let Some(i) = self.buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=i).collect();
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end_matches(['\r', '\n']);
            if line.is_empty() {
                if !self.data.is_empty() {
                    let event = std::mem::take(&mut self.event);
                    out.push((event, std::mem::take(&mut self.data)));
                }
                continue;
            }
            if let Some(rest) = line.strip_prefix("event:") {
                self.event = rest.trim().to_owned();
            } else if let Some(rest) = line.strip_prefix("data:") {
                let rest = rest.strip_prefix(' ').unwrap_or(rest);
                if !self.data.is_empty() {
                    self.data.push('\n');
                }
                self.data.push_str(rest);
            }
        }
        out
    }
}

/// The streamed ask: forward `retrieval` and `delta` frames to `progress`, and take the final
/// tool answer from `done`. A frame-level `error` becomes a tool error with the reference's
/// retryability prefix. A stream that ends without `done` is retryable: no answer was recorded.
async fn ask_streamed(
    service: &ServiceClient,
    body: Value,
    progress: &UnboundedSender<Value>,
) -> Result<Value, String> {
    let mut response = service.post_stream("/api/ask/stream", body).await?;
    let mut parser = SseParser::default();
    let mut done: Option<Value> = None;
    while let Some(chunk) = response.chunk().await.map_err(|error| {
        format!(
            "[retryable] reading POST /api/ask/stream failed: {}",
            error.without_url()
        )
    })? {
        for (event, data) in parser.push(&chunk) {
            match event.as_str() {
                "retrieval" | "delta" => {
                    let Ok(frame) = serde_json::from_str::<Value>(&data) else {
                        continue;
                    };
                    let forwarded = if event == "retrieval" {
                        json!({"type": "retrieval", "retrieval": frame})
                    } else {
                        json!({"type": "delta", "text": frame.get("text").cloned().unwrap_or(Value::Null)})
                    };
                    // A preview chunk is optional: a closed channel (the forwarder stopped)
                    // must not lose the answer, which is still in the `done` frame.
                    let _ = progress.send(forwarded);
                }
                "done" => done = serde_json::from_str(&data).ok(),
                "error" => {
                    let frame: Value = serde_json::from_str(&data).unwrap_or(Value::Null);
                    let code = frame
                        .get("code")
                        .and_then(Value::as_str)
                        .unwrap_or("internal");
                    let message = frame
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("stream error");
                    let class = if matches!(code, "generation_unavailable" | "internal") {
                        "[retryable]"
                    } else {
                        "[permanent]"
                    };
                    return Err(format!("{class} /api/ask/stream: {code}: {message}"));
                }
                _ => {}
            }
        }
    }
    done.ok_or_else(|| "[retryable] /api/ask/stream ended without a done frame".to_owned())
}

/// The prompt number of the document at `position` (0-based) in the prompt's document order.
///
/// One numbering derivation for both branches: strata_rag's `AskDocument::number` is the 1-based
/// position in the prompt (`documents()` assigns `n + 1` in `group_documents(results)` order, the
/// number the answer's markers cite), so it is authoritative when strata supplies it; without it
/// the position itself is the prompt number. A source keeps that number even when only some
/// documents are cited, so the emitted list may have gaps and is never compacted.
fn prompt_number(doc: Option<&Value>, position: usize) -> u64 {
    doc.and_then(|d| d.get("number"))
        .and_then(Value::as_u64)
        .filter(|n| *n > 0)
        .unwrap_or(position as u64 + 1)
}

/// One source per **cited document**, in strata_rag's `documents` order, and one citation (the
/// document's first cited chunk) per source.
///
/// The source carries the document's retrieved passages joined as the model read them under that
/// number, so a downstream step that needs the text (and the case record) has it. An older strata
/// without `documents` is grouped from the cited chunks by `document_id` instead, numbered by the
/// same prompt document order (first appearance in `results`) rather than citation order.
fn document_sources(answer: &Value) -> (Vec<Value>, Vec<Value>) {
    let results = answer
        .get("results")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let cited: Vec<Value> = answer
        .get("citations")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let text_of = |id: &Value| -> String {
        results
            .iter()
            .rfind(|r| r.get("chunk_id") == Some(id))
            .and_then(|r| r.get("text").and_then(Value::as_str))
            .unwrap_or_default()
            .to_string()
    };

    let mut sources = Vec::new();
    let mut citations = Vec::new();
    if let Some(documents) = answer.get("documents").and_then(Value::as_array) {
        for (position, doc) in documents.iter().enumerate() {
            let ids: Vec<Value> = doc
                .get("chunk_ids")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            // The document's first cited chunk, in its prompt order, is the representative.
            let Some(first) = ids.iter().find(|id| cited.contains(*id)) else {
                continue;
            };
            let text = ids
                .iter()
                .map(text_of)
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
                .join("\n\n");
            sources.push(json!({
                "number": prompt_number(Some(doc), position),
                "chunk_id": first,
                "document_id": detail(doc, "document_id"),
                "store_path": detail(doc, "store_path"),
                "title": detail(doc, "title"),
                "source": detail(doc, "source"),
                "page_start": detail(doc, "page_start"),
                "page_end": detail(doc, "page_end"),
                "text": text,
            }));
            citations.push(first.clone());
        }
        return (sources, citations);
    }

    // The prompt's document order, as strata_rag's `group_documents(results)` derives it: each
    // document's 1-based position among the distinct documents in retrieval order. The emitted
    // subset keeps those numbers (gaps stay gaps); numbering the cited groups 1..n by citation
    // order would point a marker at the wrong document.
    let mut order: Vec<Value> = Vec::new();
    for result in &results {
        let document = detail(result, "document_id");
        if !order.contains(&document) {
            order.push(document);
        }
    }
    let mut groups: Vec<(Value, Vec<Value>)> = Vec::new();
    for id in &cited {
        let Some(result) = results.iter().rfind(|r| r.get("chunk_id") == Some(id)) else {
            continue;
        };
        let document = detail(result, "document_id");
        if let Some(position) = groups.iter().position(|(d, _)| *d == document) {
            let ids = &mut groups[position].1;
            if !ids.contains(id) {
                ids.push(id.clone());
            }
        } else {
            groups.push((document, vec![id.clone()]));
        }
    }
    for (position, document) in order.iter().enumerate() {
        let Some((_, ids)) = groups.iter().find(|(d, _)| d == document) else {
            continue;
        };
        let ord = |id: &Value| -> i64 {
            results
                .iter()
                .rfind(|r| r.get("chunk_id") == Some(id))
                .and_then(|r| r.get("ord").and_then(Value::as_i64))
                .unwrap_or(0)
        };
        let mut ordered = ids.clone();
        ordered.sort_by_key(ord);
        let Some(first) = ordered.first().cloned() else {
            continue;
        };
        let result = results
            .iter()
            .rfind(|r| r.get("chunk_id") == Some(&first))
            .cloned()
            .unwrap_or(Value::Null);
        let text = ordered
            .iter()
            .map(text_of)
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join("\n\n");
        sources.push(json!({
            "number": prompt_number(None, position),
            "chunk_id": first,
            "document_id": detail(&result, "document_id"),
            "store_path": detail(&result, "store_path"),
            "title": detail(&result, "title"),
            "source": detail(&result, "source"),
            "page_start": detail(&result, "page_start"),
            "page_end": detail(&result, "page_end"),
            "text": text,
        }));
        citations.push(first);
    }
    (sources, citations)
}

/// One result field, or JSON null when the upstream omits it (`page_start` is null for a
/// document without pages).
fn detail(result: &Value, field: &str) -> Value {
    result.get(field).cloned().unwrap_or(Value::Null)
}

/// Register the faq tool.
pub fn register(provider: &mut BuiltinProvider) {
    provider.register(BuiltinTool::new(
        "faq",
        "ask",
        ASK_DESCRIPTION,
        schema(json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "question": {"type": "string"},
                "leaf_ids": {
                    "anyOf": [
                        {"items": {"type": "string"}, "type": "array"},
                        {"type": "null"},
                    ],
                    "default": null,
                },
                "instructions": {
                    "anyOf": [{"type": "string"}, {"type": "null"}],
                    "default": null,
                },
                "max_tokens": {
                    "anyOf": [
                        {"maximum": MAX_ANSWER_TOKENS, "minimum": 1, "type": "integer"},
                        {"type": "null"},
                    ],
                    "default": null,
                },
            },
            "required": ["question"],
        })),
        Arc::new(|caller, arguments| {
            boxed(async move {
                let question = text_argument(&arguments, "question")?;
                // Validate the filter first: the reference refuses a bad one before it
                // resolves the strata_rag client.
                let scope = match arguments.get("leaf_ids") {
                    None | Some(Value::Null) => None,
                    Some(value) => Some(leaf_ids(value)?),
                };
                let instructions = instructions_argument(&arguments)?;
                let max_tokens = max_tokens_argument(&arguments)?;
                let service = client::strata_rag(&caller)?;
                let progress = caller.progress.clone();
                success(
                    ask(
                        &service,
                        &question,
                        scope,
                        instructions.as_deref(),
                        max_tokens,
                        progress.as_ref(),
                    )
                    .await?,
                )
            })
        }),
    ));
}
