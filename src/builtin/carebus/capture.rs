//! The conveyor-backed capture tools: `crm_capture_lead`, `crm_add_note` and
//! `crm_link_contact_company`.
//!
//! These write through conveyor's action API, not the demo backends. The path is #2063's,
//! proved in `conveyor/crates/actions/tests/crm_write_path.rs`: a conveyor-app licence token
//! authenticates as the tenant's `mcp` channel, and the tenant grant admits exactly
//! `cards.create`, `cards.comment`, `trace_links.create` and `custom_fields.set_value`.
//!
//! Idempotency is scoped `(tenant, action, key)` on conveyor's side, so every logical write
//! gets its own key: the create under the conversation key, each field value under
//! `<conversation>:<field>`, each link under `<conversation>:contact|company`. Reusing one key
//! across two calls of the same action would replay the first write instead of making the
//! second — the bug this comment exists to prevent.
//!
//! The board and field ids are tenant configuration, read from the deployment's environment.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::builtin::{BuiltinProvider, BuiltinTool, boxed};

use super::client::{self, ServiceClient};
use super::{schema, success};

/// The live tenant's CRM board, its intake lane and the three capture fields.
#[derive(Clone, Debug)]
pub struct BoardConfig {
    /// The board `projects.create {project_type_code: "crm"}` materialised.
    pub board_id: String,
    /// The board's `intake` lane.
    pub list_id: String,
    /// `custom_fields.create` ids for the three fields a prospect fills.
    pub source_field: String,
    pub email_field: String,
    pub company_field: String,
}

fn required_env(name: &str) -> Result<String, String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("[permanent] {name} is not set on the MCP server"))
}

/// The tenant configuration the capture tools write against.
pub fn board_config() -> Result<BoardConfig, String> {
    Ok(BoardConfig {
        board_id: required_env("CONVEYOR_CRM_BOARD_ID")?,
        list_id: required_env("CONVEYOR_CRM_LIST_ID")?,
        source_field: required_env("CONVEYOR_CRM_FIELD_SOURCE")?,
        email_field: required_env("CONVEYOR_CRM_FIELD_EMAIL")?,
        company_field: required_env("CONVEYOR_CRM_FIELD_COMPANY")?,
    })
}

/// The action's route, exactly as the API serves it.
fn action_path(action: &str) -> String {
    format!("/api/actions/{action}/invocations")
}

/// Invoke one conveyor action with its `Idempotency-Key` and return the action's output.
///
/// conveyor wraps an invocation body in `output`; a backend that returned the document
/// unwrapped is accepted unchanged, the same tolerance the tests' helper has.
async fn invoke(
    service: &ServiceClient,
    action: &str,
    input: Value,
    key: &str,
) -> Result<Value, String> {
    let response = service
        .post_with_headers(
            &action_path(action),
            json!({ "input": input }),
            &[("idempotency-key", key)],
        )
        .await?;
    Ok(response
        .get("output")
        .cloned()
        .unwrap_or_else(|| response.clone()))
}

fn card_id(output: &Value) -> Result<String, String> {
    output
        .get("id")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "[permanent] cards.create returned no card id".to_owned())
}

/// A conversation's key prefix. The identifier is the caller's, so a retried turn reuses it;
/// an id that already carries the prefix is not prefixed twice (the deployed proof measured
/// `carebus:carebus:…` when the caller passed the prefixed form).
pub(crate) fn conversation_key(conversation_id: &str) -> String {
    if conversation_id.starts_with("carebus:") {
        conversation_id.to_owned()
    } else {
        format!("carebus:{conversation_id}")
    }
}

/// A capture request's three fields, as the tool received them.
pub struct Capture {
    pub name: String,
    pub source: String,
    pub email: String,
    pub company_name: String,
}

/// Create a `crm_lead` card and set its three field values.
///
/// A create that succeeded followed by a field that failed returns the error with the card id:
/// a retry under the same conversation key replays the create (one card) and upserts the
/// field, finishing the capture rather than making a second lead.
pub async fn capture_lead(
    service: &ServiceClient,
    board: &BoardConfig,
    capture: &Capture,
    conversation_id: &str,
) -> Result<Value, String> {
    let key = conversation_key(conversation_id);
    let created = invoke(
        service,
        "cards.create",
        json!({
            "board_id": board.board_id,
            "list_id": board.list_id,
            "name": capture.name,
            "card_type_code": "crm_lead",
        }),
        &key,
    )
    .await?;
    let id = card_id(&created)?;

    // The three field writes are independent; run them concurrently so the whole capture
    // finishes within the agent's 10 s connector timeout (create ~2 s + fields ~2 s in parallel).
    let source_key = format!("{key}:source");
    let email_key = format!("{key}:email");
    let company_key = format!("{key}:company_name");
    let source = invoke(
        service,
        "custom_fields.set_value",
        json!({
            "card_id": id,
            "custom_field_id": board.source_field,
            "content": capture.source,
        }),
        &source_key,
    );
    let email = invoke(
        service,
        "custom_fields.set_value",
        json!({
            "card_id": id,
            "custom_field_id": board.email_field,
            "content": capture.email,
        }),
        &email_key,
    );
    let company = invoke(
        service,
        "custom_fields.set_value",
        json!({
            "card_id": id,
            "custom_field_id": board.company_field,
            "content": capture.company_name,
        }),
        &company_key,
    );
    let (source, email, company) = tokio::join!(source, email, company);
    for result in [source, email, company] {
        result.map_err(|error| {
            format!(
                "{error} (card {id} exists; retry the same conversation id to finish the fields)"
            )
        })?;
    }

    Ok(json!({
        "card_id": id,
        "board_id": board.board_id,
        "idempotency_key": key,
    }))
}

/// Append a comment to a card.
pub async fn add_note(
    service: &ServiceClient,
    card_id: &str,
    note: &str,
    conversation_id: &str,
) -> Result<Value, String> {
    let key = format!("{}:note", conversation_key(conversation_id));
    let created = invoke(
        service,
        "cards.comment",
        json!({ "id": card_id, "body": note }),
        &key,
    )
    .await?;
    Ok(json!({
        "card_id": card_id,
        "comment_id": created.get("id").cloned().unwrap_or(Value::Null),
        "idempotency_key": key,
    }))
}

/// Link a lead to its contact and its company with two `traces` edges.
pub async fn link_contact_company(
    service: &ServiceClient,
    lead_id: &str,
    contact_id: &str,
    company_id: &str,
    conversation_id: &str,
) -> Result<Value, String> {
    let base = conversation_key(conversation_id);
    let mut links = Vec::with_capacity(2);
    for (to_id, suffix) in [(contact_id, "contact"), (company_id, "company")] {
        let key = format!("{base}:{suffix}");
        let created = invoke(
            service,
            "trace_links.create",
            json!({
                "from_type": "card",
                "from_id": lead_id,
                "to_type": "card",
                "to_id": to_id,
                "kind": "traces",
            }),
            &key,
        )
        .await?;
        links.push(created.get("id").cloned().unwrap_or(Value::Null));
    }
    Ok(json!({
        "lead_id": lead_id,
        "contact_link_id": links[0],
        "company_link_id": links[1],
        "idempotency_key": base,
    }))
}

/// Register the three capture tools under the `crm` namespace.
pub fn register(provider: &mut BuiltinProvider) {
    provider.register(BuiltinTool::new(
        "crm",
        "capture_lead",
        "Capture a website prospect as a CRM lead: create the card and set its source, email \
         and company name. Retry with the same conversation_id to finish a partial capture.",
        capture_schema(),
        Arc::new(|_caller, arguments| {
            boxed(async move {
                let capture = Capture {
                    name: text(&arguments, "name")?,
                    source: text(&arguments, "source")?,
                    email: text(&arguments, "email")?,
                    company_name: text(&arguments, "company_name")?,
                };
                let conversation_id = text(&arguments, "conversation_id")?;
                let board = board_config()?;
                let service = client::conveyor()?;
                success(capture_lead(&service, &board, &capture, &conversation_id).await?)
            })
        }),
    ));
    provider.register(BuiltinTool::new(
        "crm",
        "add_note",
        "Append a note to a CRM card. The same conversation_id replays one note.",
        note_schema(),
        Arc::new(|_caller, arguments| {
            boxed(async move {
                let card_id = text(&arguments, "card_id")?;
                let note = text(&arguments, "note")?;
                let conversation_id = text(&arguments, "conversation_id")?;
                let service = client::conveyor()?;
                success(add_note(&service, &card_id, &note, &conversation_id).await?)
            })
        }),
    ));
    provider.register(BuiltinTool::new(
        "crm",
        "link_contact_company",
        "Link a lead to its contact and its company. The same conversation_id replays both edges.",
        link_schema(),
        Arc::new(|_caller, arguments| {
            boxed(async move {
                let lead_id = text(&arguments, "lead_id")?;
                let contact_id = text(&arguments, "contact_id")?;
                let company_id = text(&arguments, "company_id")?;
                let conversation_id = text(&arguments, "conversation_id")?;
                let service = client::conveyor()?;
                success(
                    link_contact_company(
                        &service,
                        &lead_id,
                        &contact_id,
                        &company_id,
                        &conversation_id,
                    )
                    .await?,
                )
            })
        }),
    ));
}

/// One required string argument, refused as a tool error rather than a panic.
fn text(arguments: &serde_json::Map<String, Value>, field: &str) -> Result<String, String> {
    arguments
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("[permanent] {field} is required"))
}

fn capture_schema() -> serde_json::Map<String, Value> {
    schema(json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "name": {"type": "string"},
            "source": {"type": "string"},
            "email": {"type": "string"},
            "company_name": {"type": "string"},
            "conversation_id": {"type": "string"},
        },
        "required": ["name", "source", "email", "company_name", "conversation_id"],
    }))
}

fn note_schema() -> serde_json::Map<String, Value> {
    schema(json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "card_id": {"type": "string"},
            "note": {"type": "string"},
            "conversation_id": {"type": "string"},
        },
        "required": ["card_id", "note", "conversation_id"],
    }))
}

fn link_schema() -> serde_json::Map<String, Value> {
    schema(json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "lead_id": {"type": "string"},
            "contact_id": {"type": "string"},
            "company_id": {"type": "string"},
            "conversation_id": {"type": "string"},
        },
        "required": ["lead_id", "contact_id", "company_id", "conversation_id"],
    }))
}
