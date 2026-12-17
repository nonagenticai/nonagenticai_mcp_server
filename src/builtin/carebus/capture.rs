//! The conveyor-backed capture tools: `crm_capture_lead`, `crm_add_note`,
//! `crm_link_contact_company` and `crm_record_handover`.
//!
//! These write through conveyor's action API, not the demo backends. The path is #2063's,
//! proved in `conveyor/crates/actions/tests/crm_write_path.rs`: a conveyor-app licence token
//! authenticates as the tenant's `mcp` channel, and the tenant grant admits exactly
//! `cards.create`, `cards.comment`, `trace_links.create` and `custom_fields.set_value`.
//!
//! Idempotency is scoped `(tenant, action, key)` on conveyor's side, so every logical write
//! gets its own key: the create under the conversation key, each field value under
//! `<conversation>:<field>`, each link under `<conversation>:contact|company`. A handover
//! scopes every write under `<conversation>:handover:<handover_id or latest>` with its own
//! suffix (`:source`, `:email`, `:company_name`, `:conversation`, the attribution fields
//! `:origin`, `:landing_page`, `:referrer`, `:utm_source`, `:utm_medium`, `:utm_campaign`,
//! `:utm_term`, `:utm_content`, and `:comment`). Reusing one key across two calls of the same
//! action would replay the first write instead of making the second — the bug this comment
//! exists to prevent.
//!
//! The board, field ids and bearer are tenant configuration: the deployment's global
//! `CONVEYOR_CRM_*` / `CONVEYOR_TOKEN` environment, or a per-caller route from
//! `CONVEYOR_CRM_TENANTS` when the caller's tenant is named there. A mapped tenant is served
//! only from its route — a missing token or board refuses, never falling back to the global
//! configuration; a caller the map does not name keeps the global configuration unchanged for
//! lead capture. Handovers are stricter: when the map configures any route, an unmapped caller
//! is refused rather than falling back to the global board.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::builtin::{BuiltinProvider, BuiltinTool, boxed};

use super::client::{self, ServiceClient};
use super::{schema, success};

/// Environment variable holding the per-tenant capture routes: a JSON object keyed by the
/// caller's tenant id.
pub const ROUTES_ENV: &str = "CONVEYOR_CRM_TENANTS";

/// The live tenant's CRM board, its intake lane and the three capture fields.
///
/// A mapped route may also name the custom field that carries the conversation id (the join to
/// the exported transcript) and the card types of the linked contact and company cards a lead
/// carries (D5). Absent means off: the global route keeps the original lead-only behaviour.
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
    /// The custom field that carries the agent conversation id, when the route configures one.
    pub conversation_field: Option<String>,
    /// Website attribution fields, each set only when configured and the lead carries a value.
    pub origin_field: Option<String>,
    pub landing_page_field: Option<String>,
    pub referrer_field: Option<String>,
    pub utm_source_field: Option<String>,
    pub utm_medium_field: Option<String>,
    pub utm_campaign_field: Option<String>,
    pub utm_term_field: Option<String>,
    pub utm_content_field: Option<String>,
    /// The card type of the contact card created and linked for the lead, when configured.
    pub contact_card_type: Option<String>,
    /// The card type of the company card created and linked for the lead, when configured.
    pub company_card_type: Option<String>,
}

/// One caller tenant's capture route: its board and the variable holding its own conveyor
/// licence bearer.
#[derive(Clone, Debug)]
pub struct TenantRoute {
    pub board: BoardConfig,
    pub token_env: String,
}

/// The capture routes read from the deployment, keyed by caller tenant id.
///
/// An empty map is the deployment's single-tenant configuration: every caller uses the global
/// `CONVEYOR_CRM_*` / `CONVEYOR_TOKEN` variables. `invalid` carries a configuration error so
/// the provider refuses every capture call rather than silently serving the wrong tenant.
#[derive(Clone, Debug, Default)]
pub struct CaptureRoutes {
    tenants: BTreeMap<String, TenantRoute>,
    invalid: Option<String>,
}

#[derive(Deserialize)]
struct TenantRouteConfig {
    board_id: String,
    list_id: String,
    source_field: String,
    email_field: String,
    company_field: String,
    token_env: String,
    #[serde(default)]
    conversation_field: Option<String>,
    #[serde(default)]
    origin_field: Option<String>,
    #[serde(default)]
    landing_page_field: Option<String>,
    #[serde(default)]
    referrer_field: Option<String>,
    #[serde(default)]
    utm_source_field: Option<String>,
    #[serde(default)]
    utm_medium_field: Option<String>,
    #[serde(default)]
    utm_campaign_field: Option<String>,
    #[serde(default)]
    utm_term_field: Option<String>,
    #[serde(default)]
    utm_content_field: Option<String>,
    #[serde(default)]
    contact_card_type: Option<String>,
    #[serde(default)]
    company_card_type: Option<String>,
}

/// A caller's resolved write target: the board to write and the client carrying its bearer.
#[derive(Debug)]
pub struct CaptureTarget {
    pub board: BoardConfig,
    pub service: ServiceClient,
}

fn env_name(value: &str) -> bool {
    let mut bytes = value.bytes();
    matches!(bytes.next(), Some(b'A'..=b'Z'))
        && value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

fn non_empty(tenant: &str, field: &str, value: String) -> Result<String, String> {
    if value.trim().is_empty() {
        Err(format!(
            "[permanent] {ROUTES_ENV}[{tenant}].{field} must not be empty"
        ))
    } else {
        Ok(value)
    }
}

fn optional_non_empty(
    tenant: &str,
    field: &str,
    value: Option<String>,
) -> Result<Option<String>, String> {
    match value {
        None => Ok(None),
        Some(value) => non_empty(tenant, field, value).map(Some),
    }
}

impl CaptureRoutes {
    /// Parse the routes from a lookup (a map in tests).
    ///
    /// Unset or blank `CONVEYOR_CRM_TENANTS` is the empty map. Malformed JSON, an empty tenant
    /// key, a blank field or an invalid token variable name is a `[permanent]` error.
    pub fn from_lookup(get: &impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let Some(raw) = get(ROUTES_ENV).filter(|value| !value.trim().is_empty()) else {
            return Ok(Self::default());
        };
        let parsed: BTreeMap<String, TenantRouteConfig> = serde_json::from_str(&raw)
            .map_err(|error| format!("[permanent] {ROUTES_ENV} is not valid JSON: {error}"))?;
        let mut tenants = BTreeMap::new();
        for (tenant, route) in parsed {
            if tenant.trim().is_empty() {
                return Err(format!(
                    "[permanent] {ROUTES_ENV} contains an empty tenant key"
                ));
            }
            let token_env = non_empty(&tenant, "token_env", route.token_env)?;
            if !env_name(&token_env) {
                return Err(format!(
                    "[permanent] {ROUTES_ENV}[{tenant}].token_env must be an environment \
                     variable name (A-Z, 0-9, _)"
                ));
            }
            tenants.insert(
                tenant.clone(),
                TenantRoute {
                    board: BoardConfig {
                        board_id: non_empty(&tenant, "board_id", route.board_id)?,
                        list_id: non_empty(&tenant, "list_id", route.list_id)?,
                        source_field: non_empty(&tenant, "source_field", route.source_field)?,
                        email_field: non_empty(&tenant, "email_field", route.email_field)?,
                        company_field: non_empty(&tenant, "company_field", route.company_field)?,
                        conversation_field: optional_non_empty(
                            &tenant,
                            "conversation_field",
                            route.conversation_field,
                        )?,
                        origin_field: optional_non_empty(
                            &tenant,
                            "origin_field",
                            route.origin_field,
                        )?,
                        landing_page_field: optional_non_empty(
                            &tenant,
                            "landing_page_field",
                            route.landing_page_field,
                        )?,
                        referrer_field: optional_non_empty(
                            &tenant,
                            "referrer_field",
                            route.referrer_field,
                        )?,
                        utm_source_field: optional_non_empty(
                            &tenant,
                            "utm_source_field",
                            route.utm_source_field,
                        )?,
                        utm_medium_field: optional_non_empty(
                            &tenant,
                            "utm_medium_field",
                            route.utm_medium_field,
                        )?,
                        utm_campaign_field: optional_non_empty(
                            &tenant,
                            "utm_campaign_field",
                            route.utm_campaign_field,
                        )?,
                        utm_term_field: optional_non_empty(
                            &tenant,
                            "utm_term_field",
                            route.utm_term_field,
                        )?,
                        utm_content_field: optional_non_empty(
                            &tenant,
                            "utm_content_field",
                            route.utm_content_field,
                        )?,
                        contact_card_type: optional_non_empty(
                            &tenant,
                            "contact_card_type",
                            route.contact_card_type,
                        )?,
                        company_card_type: optional_non_empty(
                            &tenant,
                            "company_card_type",
                            route.company_card_type,
                        )?,
                    },
                    token_env,
                },
            );
        }
        Ok(Self {
            tenants,
            invalid: None,
        })
    }

    /// [`Self::from_lookup`] over the process environment.
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(&|key| std::env::var(key).ok())
    }

    /// A router that refuses every call with `error` (a bad configuration at provider build).
    pub fn refusing(error: String) -> Self {
        Self {
            tenants: BTreeMap::new(),
            invalid: Some(error),
        }
    }

    /// The conveyor client for the caller's tenant either way.
    ///
    /// A mapped tenant uses its own bearer variable; a missing token is an error, never a
    /// fallback to the global `CONVEYOR_TOKEN`. A caller the map does not name (or a caller
    /// with no tenant) keeps the global configuration.
    pub fn service_for(
        &self,
        caller_tenant: Option<&str>,
        get: &impl Fn(&str) -> Option<String>,
    ) -> Result<ServiceClient, String> {
        if let Some(error) = &self.invalid {
            return Err(error.clone());
        }
        if let Some(route) = caller_tenant.and_then(|tenant| self.tenants.get(tenant)) {
            return client::conveyor_with_token_from_lookup(&route.token_env, get);
        }
        client::conveyor_from_lookup(get)
    }

    /// Resolve the caller's write target (board and client).
    ///
    /// A caller tenant named in the map is served only from its route: a missing token or
    /// base is an error, never a fallback to the global `CONVEYOR_TOKEN` or board. A caller the
    /// map does not name (or a caller with no tenant) keeps the global configuration.
    pub fn resolve(
        &self,
        caller_tenant: Option<&str>,
        get: &impl Fn(&str) -> Option<String>,
    ) -> Result<CaptureTarget, String> {
        if let Some(error) = &self.invalid {
            return Err(error.clone());
        }
        if let Some(route) = caller_tenant.and_then(|tenant| self.tenants.get(tenant)) {
            let service = client::conveyor_with_token_from_lookup(&route.token_env, get)?;
            return Ok(CaptureTarget {
                board: route.board.clone(),
                service,
            });
        }
        Ok(CaptureTarget {
            board: board_config_from_lookup(get)?,
            service: client::conveyor_from_lookup(get)?,
        })
    }

    /// Resolve the caller's write target for a website chat handover.
    ///
    /// Handovers must land in the caller tenant's own CRM. When `CONVEYOR_CRM_TENANTS` names
    /// any route, the caller tenant must match one of them: an unmapped caller (or one carrying
    /// no tenant) is refused with a `[permanent]` error rather than served from the global
    /// board. An empty map is the single-tenant deployment, where the global
    /// `CONVEYOR_CRM_*` / `CONVEYOR_TOKEN` configuration is the only route.
    pub fn resolve_mapped(
        &self,
        caller_tenant: Option<&str>,
        get: &impl Fn(&str) -> Option<String>,
    ) -> Result<CaptureTarget, String> {
        if let Some(error) = &self.invalid {
            return Err(error.clone());
        }
        if self.tenants.is_empty() {
            return Ok(CaptureTarget {
                board: board_config_from_lookup(get)?,
                service: client::conveyor_from_lookup(get)?,
            });
        }
        let Some(tenant) = caller_tenant else {
            return Err(format!(
                "[permanent] a handover needs an explicit {ROUTES_ENV} route; this caller \
                 carries no tenant"
            ));
        };
        let Some(route) = self.tenants.get(tenant) else {
            return Err(format!(
                "[permanent] no {ROUTES_ENV} route for caller tenant {tenant}; handovers never \
                 fall back to the global CRM board"
            ));
        };
        let service = client::conveyor_with_token_from_lookup(&route.token_env, get)?;
        Ok(CaptureTarget {
            board: route.board.clone(),
            service,
        })
    }
}

/// The global capture board from a lookup (`CONVEYOR_CRM_*`).
pub fn board_config_from_lookup(
    get: &impl Fn(&str) -> Option<String>,
) -> Result<BoardConfig, String> {
    let required = |name: &str| -> Result<String, String> {
        get(name)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("[permanent] {name} is not set on the MCP server"))
    };
    Ok(BoardConfig {
        board_id: required("CONVEYOR_CRM_BOARD_ID")?,
        list_id: required("CONVEYOR_CRM_LIST_ID")?,
        source_field: required("CONVEYOR_CRM_FIELD_SOURCE")?,
        email_field: required("CONVEYOR_CRM_FIELD_EMAIL")?,
        company_field: required("CONVEYOR_CRM_FIELD_COMPANY")?,
        conversation_field: None,
        origin_field: None,
        landing_page_field: None,
        referrer_field: None,
        utm_source_field: None,
        utm_medium_field: None,
        utm_campaign_field: None,
        utm_term_field: None,
        utm_content_field: None,
        contact_card_type: None,
        company_card_type: None,
    })
}

/// The global capture board from the process environment.
pub fn board_config() -> Result<BoardConfig, String> {
    board_config_from_lookup(&|key| std::env::var(key).ok())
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

/// A capture request's fields, as the tool received them. The eight website attribution values
/// are optional: absent or blank means the lead carries no such fact.
pub struct Capture {
    pub name: String,
    pub source: String,
    pub email: String,
    pub company_name: String,
    pub origin: Option<String>,
    pub landing_page: Option<String>,
    pub referrer: Option<String>,
    pub utm_source: Option<String>,
    pub utm_medium: Option<String>,
    pub utm_campaign: Option<String>,
    pub utm_term: Option<String>,
    pub utm_content: Option<String>,
}

/// Create a linked `crm_contact` or `crm_company` card on the same board and lane.
async fn create_linked_card(
    service: &ServiceClient,
    board: &BoardConfig,
    name: &str,
    card_type_code: &str,
    key: &str,
) -> Result<String, String> {
    let created = invoke(
        service,
        "cards.create",
        json!({
            "board_id": board.board_id,
            "list_id": board.list_id,
            "name": name,
            "card_type_code": card_type_code,
        }),
        key,
    )
    .await?;
    card_id(&created)
}

/// Link the lead to one target card with a `traces` edge.
async fn link_card(
    service: &ServiceClient,
    lead_id: &str,
    to_id: &str,
    key: &str,
) -> Result<Value, String> {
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
        key,
    )
    .await?;
    Ok(created.get("id").cloned().unwrap_or(Value::Null))
}

/// Create a `crm_lead` card and set its three field values.
///
/// When the route names a `conversation_field` the card also carries the raw conversation id
/// (the join to the exported transcript); when it names `contact_card_type` / `company_card_type`
/// the capture also creates the linked contact and company cards and traces the lead to them
/// (D5). Those extra writes are idempotent under their own keys, so a retry with the same
/// conversation id finishes a partial capture without duplicating anything.
///
/// A create that succeeded followed by a failed write returns the error with the card id:
/// a retry under the same conversation key replays the create (one card) and completes the
/// remaining writes, finishing the capture rather than making a second lead.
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

    // The independent writes run concurrently so the whole capture finishes within the agent's
    // 10 s connector timeout: the three fields, the conversation field (when configured), and the
    // linked contact and company cards (when configured).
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
    let conversation = async {
        match board.conversation_field.as_deref() {
            None => None,
            Some(field) => Some(
                invoke(
                    service,
                    "custom_fields.set_value",
                    json!({
                        "card_id": id,
                        "custom_field_id": field,
                        "content": conversation_id,
                    }),
                    &format!("{key}:conversation"),
                )
                .await,
            ),
        }
    };
    let origin = async {
        match (board.origin_field.as_deref(), capture.origin.as_deref()) {
            (Some(field), Some(value)) if !value.trim().is_empty() => Some(
                invoke(
                    service,
                    "custom_fields.set_value",
                    json!({
                        "card_id": id,
                        "custom_field_id": field,
                        "content": value.trim(),
                    }),
                    &format!("{key}:origin"),
                )
                .await
                .map(|_| ()),
            ),
            _ => None,
        }
    };
    let landing_page = async {
        match (
            board.landing_page_field.as_deref(),
            capture.landing_page.as_deref(),
        ) {
            (Some(field), Some(value)) if !value.trim().is_empty() => Some(
                invoke(
                    service,
                    "custom_fields.set_value",
                    json!({
                        "card_id": id,
                        "custom_field_id": field,
                        "content": value.trim(),
                    }),
                    &format!("{key}:landing_page"),
                )
                .await
                .map(|_| ()),
            ),
            _ => None,
        }
    };
    let referrer = async {
        match (board.referrer_field.as_deref(), capture.referrer.as_deref()) {
            (Some(field), Some(value)) if !value.trim().is_empty() => Some(
                invoke(
                    service,
                    "custom_fields.set_value",
                    json!({
                        "card_id": id,
                        "custom_field_id": field,
                        "content": value.trim(),
                    }),
                    &format!("{key}:referrer"),
                )
                .await
                .map(|_| ()),
            ),
            _ => None,
        }
    };
    let utm_source = async {
        match (
            board.utm_source_field.as_deref(),
            capture.utm_source.as_deref(),
        ) {
            (Some(field), Some(value)) if !value.trim().is_empty() => Some(
                invoke(
                    service,
                    "custom_fields.set_value",
                    json!({
                        "card_id": id,
                        "custom_field_id": field,
                        "content": value.trim(),
                    }),
                    &format!("{key}:utm_source"),
                )
                .await
                .map(|_| ()),
            ),
            _ => None,
        }
    };
    let utm_medium = async {
        match (
            board.utm_medium_field.as_deref(),
            capture.utm_medium.as_deref(),
        ) {
            (Some(field), Some(value)) if !value.trim().is_empty() => Some(
                invoke(
                    service,
                    "custom_fields.set_value",
                    json!({
                        "card_id": id,
                        "custom_field_id": field,
                        "content": value.trim(),
                    }),
                    &format!("{key}:utm_medium"),
                )
                .await
                .map(|_| ()),
            ),
            _ => None,
        }
    };
    let utm_campaign = async {
        match (
            board.utm_campaign_field.as_deref(),
            capture.utm_campaign.as_deref(),
        ) {
            (Some(field), Some(value)) if !value.trim().is_empty() => Some(
                invoke(
                    service,
                    "custom_fields.set_value",
                    json!({
                        "card_id": id,
                        "custom_field_id": field,
                        "content": value.trim(),
                    }),
                    &format!("{key}:utm_campaign"),
                )
                .await
                .map(|_| ()),
            ),
            _ => None,
        }
    };
    let utm_term = async {
        match (board.utm_term_field.as_deref(), capture.utm_term.as_deref()) {
            (Some(field), Some(value)) if !value.trim().is_empty() => Some(
                invoke(
                    service,
                    "custom_fields.set_value",
                    json!({
                        "card_id": id,
                        "custom_field_id": field,
                        "content": value.trim(),
                    }),
                    &format!("{key}:utm_term"),
                )
                .await
                .map(|_| ()),
            ),
            _ => None,
        }
    };
    let utm_content = async {
        match (
            board.utm_content_field.as_deref(),
            capture.utm_content.as_deref(),
        ) {
            (Some(field), Some(value)) if !value.trim().is_empty() => Some(
                invoke(
                    service,
                    "custom_fields.set_value",
                    json!({
                        "card_id": id,
                        "custom_field_id": field,
                        "content": value.trim(),
                    }),
                    &format!("{key}:utm_content"),
                )
                .await
                .map(|_| ()),
            ),
            _ => None,
        }
    };
    let contact = async {
        match board.contact_card_type.as_deref() {
            None => None,
            Some(card_type) => Some(
                create_linked_card(
                    service,
                    board,
                    &capture.name,
                    card_type,
                    &format!("{key}:contact_card"),
                )
                .await,
            ),
        }
    };
    let company_card = async {
        match board.company_card_type.as_deref() {
            None => None,
            Some(card_type) => Some(
                create_linked_card(
                    service,
                    board,
                    &capture.company_name,
                    card_type,
                    &format!("{key}:company_card"),
                )
                .await,
            ),
        }
    };
    let (
        source,
        email,
        company,
        conversation,
        origin,
        landing_page,
        referrer,
        utm_source,
        utm_medium,
        utm_campaign,
        utm_term,
        utm_content,
        contact,
        company_card,
    ) = tokio::join!(
        source,
        email,
        company,
        conversation,
        origin,
        landing_page,
        referrer,
        utm_source,
        utm_medium,
        utm_campaign,
        utm_term,
        utm_content,
        contact,
        company_card
    );

    let mut failure: Option<String> = None;
    for result in [
        source.map(|_| ()),
        email.map(|_| ()),
        company.map(|_| ()),
        conversation
            .map(|result| result.map(|_| ()))
            .unwrap_or(Ok(())),
        origin.unwrap_or(Ok(())),
        landing_page.unwrap_or(Ok(())),
        referrer.unwrap_or(Ok(())),
        utm_source.unwrap_or(Ok(())),
        utm_medium.unwrap_or(Ok(())),
        utm_campaign.unwrap_or(Ok(())),
        utm_term.unwrap_or(Ok(())),
        utm_content.unwrap_or(Ok(())),
    ] {
        if let Err(error) = result {
            failure.get_or_insert(error);
        }
    }
    let contact_id = match contact {
        None => None,
        Some(Ok(id)) => Some(id),
        Some(Err(error)) => {
            failure.get_or_insert(error);
            None
        }
    };
    let company_id = match company_card {
        None => None,
        Some(Ok(id)) => Some(id),
        Some(Err(error)) => {
            failure.get_or_insert(error);
            None
        }
    };
    if let Some(error) = failure {
        return Err(format!(
            "{error} (card {id} exists; retry the same conversation id to finish the capture)"
        ));
    }

    // Link the lead to the cards the route asked for (both links are independent).
    let contact_link = async {
        match contact_id.as_deref() {
            None => None,
            Some(target) => {
                Some(link_card(service, &id, target, &format!("{key}:contact_link")).await)
            }
        }
    };
    let company_link = async {
        match company_id.as_deref() {
            None => None,
            Some(target) => {
                Some(link_card(service, &id, target, &format!("{key}:company_link")).await)
            }
        }
    };
    let (contact_link, company_link) = tokio::join!(contact_link, company_link);
    let mut contact_link_id = Value::Null;
    let mut company_link_id = Value::Null;
    for (slot, result) in [
        (&mut contact_link_id, contact_link),
        (&mut company_link_id, company_link),
    ] {
        if let Some(result) = result {
            match result {
                Ok(value) => *slot = value,
                Err(error) => {
                    return Err(format!(
                        "{error} (card {id} exists; retry the same conversation id to finish \
                         the links)"
                    ));
                }
            }
        }
    }

    Ok(json!({
        "card_id": id,
        "contact_id": contact_id.map(Value::from).unwrap_or(Value::Null),
        "company_id": company_id.map(Value::from).unwrap_or(Value::Null),
        "contact_link_id": contact_link_id,
        "company_link_id": company_link_id,
        "conversation_id": conversation_id,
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

/// A website chat handover's facts, as the tool received them. Optional fields are trimmed and
/// absent when blank: a support handover may carry no email or company.
pub struct Handover {
    pub conversation_id: String,
    pub handover_id: Option<String>,
    pub reason: Option<String>,
    pub name: Option<String>,
    pub email: Option<String>,
    pub company_name: Option<String>,
    pub subject: Option<String>,
    pub summary: Option<String>,
    pub origin: Option<String>,
    pub landing_page: Option<String>,
    pub referrer: Option<String>,
    pub utm_source: Option<String>,
    pub utm_medium: Option<String>,
    pub utm_campaign: Option<String>,
    pub utm_term: Option<String>,
    pub utm_content: Option<String>,
}

/// The handover's key suffix: the trimmed `handover_id`, else `latest`. A leading `handover:`
/// is stripped so the key is never empty or double-prefixed.
pub(crate) fn handover_key(handover_id: Option<&str>) -> String {
    let trimmed = handover_id.unwrap_or_default().trim();
    let stripped = trimmed.strip_prefix("handover:").unwrap_or(trimmed).trim();
    if stripped.is_empty() {
        "latest".to_owned()
    } else {
        stripped.to_owned()
    }
}

fn trim_optional(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

impl Handover {
    /// The same handover with every optional fact trimmed and blanks dropped, so the handler
    /// and a direct caller agree on what counts as absent. A wire party id (`wc:<uuid>` for an
    /// anonymous web chat visitor) is an internal reference, never a visitor name: it is dropped.
    fn normalized(&self) -> Self {
        Self {
            conversation_id: self.conversation_id.clone(),
            handover_id: trim_optional(self.handover_id.as_deref()),
            reason: trim_optional(self.reason.as_deref()),
            name: trim_optional(self.name.as_deref()).filter(|name| !is_wire_party_id(name)),
            email: trim_optional(self.email.as_deref()),
            company_name: trim_optional(self.company_name.as_deref()),
            subject: trim_optional(self.subject.as_deref()),
            summary: trim_optional(self.summary.as_deref()),
            origin: trim_optional(self.origin.as_deref()),
            landing_page: trim_optional(self.landing_page.as_deref()),
            referrer: trim_optional(self.referrer.as_deref()),
            utm_source: trim_optional(self.utm_source.as_deref()),
            utm_medium: trim_optional(self.utm_medium.as_deref()),
            utm_campaign: trim_optional(self.utm_campaign.as_deref()),
            utm_term: trim_optional(self.utm_term.as_deref()),
            utm_content: trim_optional(self.utm_content.as_deref()),
        }
    }
}

/// Bound a string to at most `max_chars` characters, on a character boundary.
fn bounded(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

fn handover_card_name(handover: &Handover) -> String {
    let label = handover
        .subject
        .as_deref()
        .or(handover.name.as_deref())
        .unwrap_or(&handover.conversation_id);
    let name = match handover.handover_id.as_deref() {
        Some(id) => format!("Website handover {id}: {label}"),
        None => format!("Website handover: {label}"),
    };
    bounded(&name, 200)
}

fn handover_description(handover: &Handover) -> String {
    let mut facts = Vec::new();
    if let Some(id) = &handover.handover_id {
        facts.push(format!("Handover: {id}"));
    }
    if let Some(reason) = &handover.reason {
        facts.push(format!("Reason: {reason}"));
    }
    facts.push(format!("Conversation: {}", handover.conversation_id));
    if let Some(name) = &handover.name {
        facts.push(format!("Name: {name}"));
    }
    if let Some(email) = &handover.email {
        facts.push(format!("Email: {email}"));
    }
    if let Some(company) = &handover.company_name {
        facts.push(format!("Company: {company}"));
    }
    if let Some(subject) = &handover.subject {
        facts.push(format!("Subject: {subject}"));
    }
    if let Some(summary) = &handover.summary {
        facts.push(format!("Summary: {summary}"));
    }
    facts.join("\n")
}

fn handover_meta(handover: &Handover) -> Value {
    let mut meta = serde_json::Map::new();
    if let Some(id) = &handover.handover_id {
        meta.insert("handover_id".to_owned(), Value::from(id.clone()));
    }
    meta.insert(
        "conversation_id".to_owned(),
        Value::from(handover.conversation_id.clone()),
    );
    if let Some(reason) = &handover.reason {
        meta.insert("reason".to_owned(), Value::from(reason.clone()));
    }
    meta.insert("source".to_owned(), Value::from("website_chat_handover"));
    Value::Object(meta)
}

fn handover_comment_body(handover: &Handover) -> Option<String> {
    let detail = handover.summary.as_deref().or(handover.subject.as_deref());
    if detail.is_none() && handover.reason.is_none() {
        return None;
    }
    let id = handover_key(handover.handover_id.as_deref());
    let mut body = format!("Website chat handover {id}");
    if let Some(reason) = &handover.reason {
        body.push_str(&format!(" ({reason})"));
    }
    if let Some(detail) = detail {
        body.push_str(&format!(": {detail}"));
    }
    Some(bounded(&body, 2000))
}

/// A wire party id (`wc:<uuid>` for an anonymous web chat visitor, or a `web:` prefix): an
/// internal channel reference, not a human name.
fn is_wire_party_id(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    lower.starts_with("wc:") || lower.starts_with("web:")
}

/// [`record_handover`] with bounded retries for retryable failures. A partial failure leaves the
/// card (and any succeeding writes) behind; retrying the same call replays those idempotent keys
/// and finishes only the missing writes. Permanent errors are returned immediately.
pub async fn record_handover_retrying(
    service: &ServiceClient,
    board: &BoardConfig,
    handover: &Handover,
) -> Result<Value, String> {
    const ATTEMPTS: u32 = 3;
    let mut last = None;
    for attempt in 0..ATTEMPTS {
        match record_handover(service, board, handover).await {
            Ok(value) => return Ok(value),
            Err(error) if error.starts_with("[permanent]") => return Err(error),
            Err(error) => {
                last = Some(error);
                if attempt + 1 < ATTEMPTS {
                    tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt + 1))).await;
                }
            }
        }
    }
    Err(last.unwrap_or_else(|| "[retryable] handover record failed".to_owned()))
}

/// Write one configured, non-empty attribution field on a card, or `None` when the route has no
/// field for it or the handover carries no value.
async fn set_attribution_field(
    service: &ServiceClient,
    card_id: &str,
    field: Option<&str>,
    value: Option<&str>,
    key: String,
) -> Option<Result<(), String>> {
    match (field, value) {
        (Some(field), Some(value)) if !value.trim().is_empty() => Some(
            invoke(
                service,
                "custom_fields.set_value",
                json!({
                    "card_id": card_id,
                    "custom_field_id": field,
                    "content": value.trim(),
                }),
                &key,
            )
            .await
            .map(|_| ()),
        ),
        _ => None,
    }
}

/// Record a website chat handover as a `crm_lead` card with its fields and handover note.
///
/// The card is created first; its field values and comment then run concurrently, each under
/// its own key scoped to the conversation and handover. A failed write after the create returns
/// the error with the card id: retrying with the same `conversation_id` and `handover_id`
/// replays the create (one card) and finishes the remaining idempotent writes.
pub async fn record_handover(
    service: &ServiceClient,
    board: &BoardConfig,
    handover: &Handover,
) -> Result<Value, String> {
    let normalized = handover.normalized();
    let handover = &normalized;
    let conversation_id = handover.conversation_id.as_str();
    let base = format!(
        "{}:handover:{}",
        conversation_key(conversation_id),
        handover_key(handover.handover_id.as_deref())
    );
    let created = invoke(
        service,
        "cards.create",
        json!({
            "board_id": board.board_id,
            "list_id": board.list_id,
            "card_type_code": "crm_lead",
            "name": handover_card_name(handover),
            "description": handover_description(handover),
            "meta": handover_meta(handover),
        }),
        &base,
    )
    .await?;
    let id = card_id(&created)?;

    let source_key = format!("{base}:source");
    let source = invoke(
        service,
        "custom_fields.set_value",
        json!({
            "card_id": id,
            "custom_field_id": board.source_field,
            "content": "website_chat_handover",
        }),
        &source_key,
    );
    let email = async {
        match handover.email.as_deref() {
            None => None,
            Some(email) => Some(
                invoke(
                    service,
                    "custom_fields.set_value",
                    json!({
                        "card_id": id,
                        "custom_field_id": board.email_field,
                        "content": email,
                    }),
                    &format!("{base}:email"),
                )
                .await
                .map(|_| ()),
            ),
        }
    };
    let company = async {
        match handover.company_name.as_deref() {
            None => None,
            Some(company_name) => Some(
                invoke(
                    service,
                    "custom_fields.set_value",
                    json!({
                        "card_id": id,
                        "custom_field_id": board.company_field,
                        "content": company_name,
                    }),
                    &format!("{base}:company_name"),
                )
                .await
                .map(|_| ()),
            ),
        }
    };
    let conversation = async {
        match board.conversation_field.as_deref() {
            None => None,
            Some(field) => Some(
                invoke(
                    service,
                    "custom_fields.set_value",
                    json!({
                        "card_id": id,
                        "custom_field_id": field,
                        "content": conversation_id,
                    }),
                    &format!("{base}:conversation"),
                )
                .await
                .map(|_| ()),
            ),
        }
    };
    let origin = set_attribution_field(
        service,
        &id,
        board.origin_field.as_deref(),
        handover.origin.as_deref(),
        format!("{base}:origin"),
    );
    let landing_page = set_attribution_field(
        service,
        &id,
        board.landing_page_field.as_deref(),
        handover.landing_page.as_deref(),
        format!("{base}:landing_page"),
    );
    let referrer = set_attribution_field(
        service,
        &id,
        board.referrer_field.as_deref(),
        handover.referrer.as_deref(),
        format!("{base}:referrer"),
    );
    let utm_source = set_attribution_field(
        service,
        &id,
        board.utm_source_field.as_deref(),
        handover.utm_source.as_deref(),
        format!("{base}:utm_source"),
    );
    let utm_medium = set_attribution_field(
        service,
        &id,
        board.utm_medium_field.as_deref(),
        handover.utm_medium.as_deref(),
        format!("{base}:utm_medium"),
    );
    let utm_campaign = set_attribution_field(
        service,
        &id,
        board.utm_campaign_field.as_deref(),
        handover.utm_campaign.as_deref(),
        format!("{base}:utm_campaign"),
    );
    let utm_term = set_attribution_field(
        service,
        &id,
        board.utm_term_field.as_deref(),
        handover.utm_term.as_deref(),
        format!("{base}:utm_term"),
    );
    let utm_content = set_attribution_field(
        service,
        &id,
        board.utm_content_field.as_deref(),
        handover.utm_content.as_deref(),
        format!("{base}:utm_content"),
    );
    // Each optional write is a future created before the join, so the attribution fields run
    // concurrently with the other writes, exactly like `capture_lead`.
    let comment = async {
        match handover_comment_body(handover) {
            None => None,
            Some(body) => Some(
                invoke(
                    service,
                    "cards.comment",
                    json!({ "id": id, "body": body }),
                    &format!("{base}:comment"),
                )
                .await
                .map(|created| created.get("id").cloned().unwrap_or(Value::Null)),
            ),
        }
    };
    let (
        source,
        email,
        company,
        conversation,
        origin,
        landing_page,
        referrer,
        utm_source,
        utm_medium,
        utm_campaign,
        utm_term,
        utm_content,
        comment,
    ) = tokio::join!(
        source,
        email,
        company,
        conversation,
        origin,
        landing_page,
        referrer,
        utm_source,
        utm_medium,
        utm_campaign,
        utm_term,
        utm_content,
        comment
    );

    let mut failure: Option<String> = None;
    if let Err(error) = source.map(|_| ()) {
        failure.get_or_insert(error);
    }
    for result in [
        email,
        company,
        conversation,
        origin,
        landing_page,
        referrer,
        utm_source,
        utm_medium,
        utm_campaign,
        utm_term,
        utm_content,
    ] {
        if let Some(Err(error)) = result {
            failure.get_or_insert(error);
        }
    }
    let mut comment_id = Value::Null;
    match comment {
        None => {}
        Some(Ok(id)) => comment_id = id,
        Some(Err(error)) => {
            failure.get_or_insert(error);
        }
    }
    if let Some(error) = failure {
        return Err(format!(
            "{error} (card {id} exists; retry with the same conversation_id and handover_id \
             to finish the handover)"
        ));
    }

    Ok(json!({
        "card_id": id,
        "comment_id": comment_id,
        "board_id": board.board_id,
        "conversation_id": conversation_id,
        "handover_id": handover.handover_id.clone().map(Value::from).unwrap_or(Value::Null),
        "idempotency_key": base,
    }))
}

/// Register the four capture tools under the `crm` namespace.
///
/// Each call resolves its target from the caller's tenant: a route in `routes` when the caller's
/// tenant is named there, else the deployment's global environment.
pub fn register(provider: &mut BuiltinProvider, routes: Arc<CaptureRoutes>) {
    let lead_routes = Arc::clone(&routes);
    provider.register(BuiltinTool::new(
        "crm",
        "capture_lead",
        "Capture a website prospect as a CRM lead: create the card and set its source, email \
         and company name. Retry with the same conversation_id to finish a partial capture.",
        capture_schema(),
        Arc::new(move |caller, arguments| {
            let routes = Arc::clone(&lead_routes);
            boxed(async move {
                let capture = Capture {
                    name: text(&arguments, "name")?,
                    source: text(&arguments, "source")?,
                    email: text(&arguments, "email")?,
                    company_name: text(&arguments, "company_name")?,
                    origin: optional_text(&arguments, "origin")?,
                    landing_page: optional_text(&arguments, "landing_page")?,
                    referrer: optional_text(&arguments, "referrer")?,
                    utm_source: optional_text(&arguments, "utm_source")?,
                    utm_medium: optional_text(&arguments, "utm_medium")?,
                    utm_campaign: optional_text(&arguments, "utm_campaign")?,
                    utm_term: optional_text(&arguments, "utm_term")?,
                    utm_content: optional_text(&arguments, "utm_content")?,
                };
                let conversation_id = text(&arguments, "conversation_id")?;
                let target =
                    routes.resolve(caller.tenant_id.as_deref(), &|key| std::env::var(key).ok())?;
                success(
                    capture_lead(&target.service, &target.board, &capture, &conversation_id)
                        .await?,
                )
            })
        }),
    ));
    let note_routes = Arc::clone(&routes);
    provider.register(BuiltinTool::new(
        "crm",
        "add_note",
        "Append a note to a CRM card. The same conversation_id replays one note.",
        note_schema(),
        Arc::new(move |caller, arguments| {
            let routes = Arc::clone(&note_routes);
            boxed(async move {
                let card_id = text(&arguments, "card_id")?;
                let note = text(&arguments, "note")?;
                let conversation_id = text(&arguments, "conversation_id")?;
                let service = routes
                    .service_for(caller.tenant_id.as_deref(), &|key| std::env::var(key).ok())?;
                success(add_note(&service, &card_id, &note, &conversation_id).await?)
            })
        }),
    ));
    let link_routes = Arc::clone(&routes);
    provider.register(BuiltinTool::new(
        "crm",
        "link_contact_company",
        "Link a lead to its contact and its company. The same conversation_id replays both edges.",
        link_schema(),
        Arc::new(move |caller, arguments| {
            let routes = Arc::clone(&link_routes);
            boxed(async move {
                let lead_id = text(&arguments, "lead_id")?;
                let contact_id = text(&arguments, "contact_id")?;
                let company_id = text(&arguments, "company_id")?;
                let conversation_id = text(&arguments, "conversation_id")?;
                let service = routes
                    .service_for(caller.tenant_id.as_deref(), &|key| std::env::var(key).ok())?;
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
    let handover_routes = Arc::clone(&routes);
    provider.register(BuiltinTool::new(
        "crm",
        "record_handover",
        "Record a website chat handover as a CRM lead: create the card, set its fields and add \
         the handover note. Retry with the same conversation_id and handover_id to finish a \
         partial record.",
        handover_schema(),
        Arc::new(move |caller, arguments| {
            let routes = Arc::clone(&handover_routes);
            boxed(async move {
                let handover = Handover {
                    conversation_id: text(&arguments, "conversation_id")?,
                    handover_id: optional_text(&arguments, "handover_id")?,
                    reason: optional_text(&arguments, "reason")?,
                    name: optional_text(&arguments, "name")?,
                    email: optional_text(&arguments, "email")?,
                    company_name: optional_text(&arguments, "company_name")?,
                    subject: optional_text(&arguments, "subject")?,
                    summary: optional_text(&arguments, "summary")?,
                    origin: optional_text(&arguments, "origin")?,
                    landing_page: optional_text(&arguments, "landing_page")?,
                    referrer: optional_text(&arguments, "referrer")?,
                    utm_source: optional_text(&arguments, "utm_source")?,
                    utm_medium: optional_text(&arguments, "utm_medium")?,
                    utm_campaign: optional_text(&arguments, "utm_campaign")?,
                    utm_term: optional_text(&arguments, "utm_term")?,
                    utm_content: optional_text(&arguments, "utm_content")?,
                };
                let target = routes
                    .resolve_mapped(caller.tenant_id.as_deref(), &|key| std::env::var(key).ok())?;
                success(record_handover_retrying(&target.service, &target.board, &handover).await?)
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

/// One optional string argument: trimmed, and absent when blank or null.
fn optional_text(
    arguments: &serde_json::Map<String, Value>,
    field: &str,
) -> Result<Option<String>, String> {
    match arguments.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => {
            let value = value.trim();
            if value.is_empty() {
                Ok(None)
            } else {
                Ok(Some(value.to_owned()))
            }
        }
        Some(_) => Err(format!("[permanent] invalid {field}: expected a string")),
    }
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
            "origin": {"type": "string"},
            "landing_page": {"type": "string"},
            "referrer": {"type": "string"},
            "utm_source": {"type": "string"},
            "utm_medium": {"type": "string"},
            "utm_campaign": {"type": "string"},
            "utm_term": {"type": "string"},
            "utm_content": {"type": "string"},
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

fn handover_schema() -> serde_json::Map<String, Value> {
    schema(json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "conversation_id": {"type": "string"},
            "handover_id": {"type": "string"},
            "reason": {"type": "string"},
            "name": {"type": "string"},
            "email": {"type": "string"},
            "company_name": {"type": "string"},
            "subject": {"type": "string"},
            "summary": {"type": "string"},
            "origin": {"type": "string"},
            "landing_page": {"type": "string"},
            "referrer": {"type": "string"},
            "utm_source": {"type": "string"},
            "utm_medium": {"type": "string"},
            "utm_campaign": {"type": "string"},
            "utm_term": {"type": "string"},
            "utm_content": {"type": "string"},
        },
        "required": ["conversation_id"],
    }))
}
