//! The Frappe Helpdesk tool: `helpdesk_create_ticket`.
//!
//! The resource API authenticates as `Authorization: token <api_key>:<api_secret>` for the
//! service user (`agent-connector@nonagentic.ai`), never as a bearer. The key and secret are
//! sealed in the `mcp` namespace's secret, not in this repository.
//!
//! Frappe's resource API has no `Idempotency-Key`. A retry after a timeout is the measured
//! failure mode — the ticket is created, the caller sees an error, and a naive retry opens a
//! second one (measured 2026-12-10: ticket 0003 existed behind a `[retryable] timeout`). The
//! tool therefore writes the conversation id into the ticket and looks for that marker before
//! creating: a retried conversation returns the existing ticket. The lookup-then-create window
//! is small, not zero; two *concurrent* first attempts can still both create, which is why the
//! tool is the caller's serialised path (one conversation, one turn at a time).

use std::sync::Arc;

use serde_json::{Value, json};

use crate::builtin::{BuiltinProvider, BuiltinTool, boxed};

use super::client::{self, ServiceClient};
use super::{schema, success};

/// The doctype's route. Frappe exposes every doctype as `/api/resource/<Doctype>`.
const TICKETS: &str = "/api/resource/HD Ticket";

/// The conversation marker written into a ticket's description.
fn marker(conversation_id: &str) -> String {
    format!("[conversation:{conversation_id}]")
}

/// The ticket this conversation already opened, if any.
async fn existing(service: &ServiceClient, conversation: &str) -> Result<Option<String>, String> {
    let filters = json!([["description", "like", format!("%{}%", marker(conversation))]]);
    let found = service
        .get(
            TICKETS,
            &[
                ("filters", filters.to_string()),
                ("fields", "[\"name\"]".to_owned()),
                ("limit", "1".to_owned()),
            ],
        )
        .await?;
    Ok(found
        .get("data")
        .and_then(Value::as_array)
        .and_then(|rows| rows.first())
        .and_then(|row| row.get("name"))
        .and_then(Value::as_str)
        .map(str::to_owned))
}

/// Create one HD Ticket for a conversation, or return the one that conversation already made.
///
/// Frappe's create response wraps the document in `data`; a body without it (an error page
/// that reached this far) is refused rather than reported as a ticket.
pub async fn create_ticket(
    service: &ServiceClient,
    subject: &str,
    description: &str,
    raised_by: Option<&str>,
    conversation_id: &str,
) -> Result<Value, String> {
    if let Some(id) = existing(service, conversation_id).await? {
        return Ok(json!({
            "ticket_id": id,
            "subject": subject,
            "replayed": true,
        }));
    }
    let mut body = json!({
        "subject": subject,
        "description": format!("{description}\n\n{}", marker(conversation_id)),
    });
    if let Some(email) = raised_by.filter(|email| !email.is_empty()) {
        body["raised_by"] = json!(email);
    }
    let created = service.post(TICKETS, body).await?;
    let document = created.get("data").unwrap_or(&created);
    let id = document
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| "[permanent] Helpdesk returned no ticket id".to_owned())?;
    Ok(json!({
        "ticket_id": id,
        "subject": subject,
        "replayed": false,
    }))
}

/// Register `helpdesk_create_ticket` under the `helpdesk` namespace.
pub fn register(provider: &mut BuiltinProvider) {
    provider.register(BuiltinTool::new(
        "helpdesk",
        "create_ticket",
        "Open a Helpdesk ticket as the service user. The same conversation_id returns the \
         ticket that conversation already opened instead of a duplicate.",
        ticket_schema(),
        Arc::new(|_caller, arguments| {
            boxed(async move {
                let subject = text(&arguments, "subject")?;
                let description = text(&arguments, "description")?;
                let conversation_id = text(&arguments, "conversation_id")?;
                let raised_by = arguments
                    .get("raised_by")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let service = client::helpdesk()?;
                success(
                    create_ticket(
                        &service,
                        &subject,
                        &description,
                        raised_by.as_deref(),
                        &conversation_id,
                    )
                    .await?,
                )
            })
        }),
    ));
}

fn text(arguments: &serde_json::Map<String, Value>, field: &str) -> Result<String, String> {
    arguments
        .get(field)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("[permanent] {field} is required"))
}

fn ticket_schema() -> serde_json::Map<String, Value> {
    schema(json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "subject": {"type": "string"},
            "description": {"type": "string"},
            "raised_by": {"type": "string"},
            "conversation_id": {"type": "string"},
        },
        "required": ["subject", "description", "conversation_id"],
    }))
}
