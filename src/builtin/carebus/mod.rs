//! The care-bus builtin tools: the reference's 13 tools plus `ebook_request`, the website
//! channel's book request, `early_access_request`, the website channel's early-access request,
//! `handover_request`, the website channel's handover request, the conveyor-backed capture
//! tools (`crm_capture_lead`, `crm_add_note`, `crm_link_contact_company`,
//! `crm_record_handover`) and `helpdesk_create_ticket`.
//!
//! Ported from the reference `src/builtin/carebus/`. Each tool keeps its reference namespace
//! (`crm`, `order`, `delivery`, `rules`, `procedures`, `faq`, `ebook`, `early_access`,
//! `handover`, `helpdesk`), so its wire name is
//! `{namespace}_{function}` and the scope tables in [`crate::builtin::scope`] grant it exactly
//! as before. Every tool answers a JSON object as MCP structured content; every failure is a
//! tool error whose text starts with `[retryable] ` or `[permanent] `.
//!
//! The upstream bases, tokens and timeouts come from [`client`]; a missing base refuses rather
//! than panics, and nothing here logs a request body, an argument or a result.

pub mod capture;
pub mod client;
pub mod crm;
pub mod delivery;
pub mod early_access;
pub mod ebook;
pub mod faq;
pub mod handover;
pub mod helpdesk;
pub mod order;
pub mod procedures;
pub mod rules;

use std::sync::Arc;

use serde_json::{Map, Value};

use crate::builtin::provider::{BuiltinProvider, HandlerResult};
use rmcp::model::CallToolResult;

/// Register the care-bus family — the reference's `mount_carebus`.
///
/// The capture tools' per-tenant routes are read from `CONVEYOR_CRM_TENANTS`. A value that
/// does not parse produces a router that refuses every capture call (never a silent global
/// fallback); the server binary also validates it at startup.
pub fn register(provider: &mut BuiltinProvider) {
    let routes = capture::CaptureRoutes::from_env().unwrap_or_else(|error| {
        tracing::error!(%error, "invalid capture routes; every capture call will be refused");
        capture::CaptureRoutes::refusing(error)
    });
    register_with_routes(provider, Arc::new(routes));
}

/// Register the care-bus family with explicit capture routes (the test and composition seam).
pub fn register_with_routes(provider: &mut BuiltinProvider, routes: Arc<capture::CaptureRoutes>) {
    capture::register(provider, routes);
    crm::register(provider);
    order::register(provider);
    delivery::register(provider);
    rules::register(provider);
    procedures::register(provider);
    faq::register(provider);
    ebook::register(provider);
    early_access::register(provider);
    handover::register(provider);
    helpdesk::register(provider);
}

/// The MCP success for one tool's JSON answer: the same value as text and as structured
/// content, which is the shape FastMCP produced for the reference.
pub fn success(value: Value) -> HandlerResult {
    Ok(CallToolResult::structured(value))
}

/// One tool's declared input schema, as the provider registers and validates it.
pub fn schema(value: Value) -> Map<String, Value> {
    value
        .as_object()
        .cloned()
        .expect("a care-bus tool schema is a JSON object")
}

/// One argument exactly as it arrived (a missing one is JSON null, so `path_id` owns the
/// refusal).
pub fn argument(arguments: &Map<String, Value>, field: &str) -> Value {
    arguments.get(field).cloned().unwrap_or(Value::Null)
}

/// One argument the provider's schema already proved is a string.
pub fn text_argument(arguments: &Map<String, Value>, field: &str) -> Result<String, String> {
    arguments
        .get(field)
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("[permanent] invalid {field}: expected a string"))
}

/// One argument the provider's schema already proved is a number.
pub fn number_argument(arguments: &Map<String, Value>, field: &str) -> Result<f64, String> {
    arguments
        .get(field)
        .and_then(Value::as_f64)
        .ok_or_else(|| format!("[permanent] invalid {field}: expected a number"))
}
