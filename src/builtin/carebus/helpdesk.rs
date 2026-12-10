//! The Frappe Helpdesk tool: `helpdesk_create_ticket`.
//!
//! The resource API authenticates as `Authorization: token <api_key>:<api_secret>` for the
//! service user (`agent-connector@nonagentic.ai`), never as a bearer. The key and secret are
//! sealed in the `mcp` namespace's secret, not in this repository.

use std::sync::Arc;

use serde_json::{Value, json};

use crate::builtin::{BuiltinProvider, BuiltinTool, boxed};

use super::client::{self, ServiceClient};
use super::{schema, success};

/// The doctype's route. Frappe exposes every doctype as `/api/resource/<Doctype>`.
const TICKETS: &str = "/api/resource/HD Ticket";

/// Create one HD Ticket and return its document id.
///
/// Frappe's create response wraps the document in `data`; a body without it (an error page
/// that reached this far) is refused rather than reported as a ticket.
pub async fn create_ticket(
    service: &ServiceClient,
    subject: &str,
    description: &str,
    raised_by: Option<&str>,
) -> Result<Value, String> {
    let mut body = json!({
        "subject": subject,
        "description": description,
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
    }))
}

/// Register `helpdesk_create_ticket` under the `helpdesk` namespace.
pub fn register(provider: &mut BuiltinProvider) {
    provider.register(BuiltinTool::new(
        "helpdesk",
        "create_ticket",
        "Open a Helpdesk ticket as the service user.",
        ticket_schema(),
        Arc::new(|_caller, arguments| {
            boxed(async move {
                let subject = text(&arguments, "subject")?;
                let description = text(&arguments, "description")?;
                let raised_by = arguments
                    .get("raised_by")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let service = client::helpdesk()?;
                success(
                    create_ticket(&service, &subject, &description, raised_by.as_deref()).await?,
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
        },
        "required": ["subject", "description"],
    }))
}
