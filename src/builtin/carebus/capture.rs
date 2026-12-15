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
//! The board, field ids and bearer are tenant configuration: the deployment's global
//! `CONVEYOR_CRM_*` / `CONVEYOR_TOKEN` environment, or a per-caller route from
//! `CONVEYOR_CRM_TENANTS` when the caller's tenant is named there. A mapped tenant is served
//! only from its route — a missing token or board refuses, never falling back to the global
//! configuration; a caller the map does not name keeps the global configuration unchanged.

use std::collections::BTreeMap;
use std::sync::Arc;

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

/// A capture request's three fields, as the tool received them.
pub struct Capture {
    pub name: String,
    pub source: String,
    pub email: String,
    pub company_name: String,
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
    let (source, email, company, conversation, contact, company_card) =
        tokio::join!(source, email, company, conversation, contact, company_card);

    let mut failure: Option<String> = None;
    for result in [
        source.map(|_| ()),
        email.map(|_| ()),
        company.map(|_| ()),
        conversation
            .map(|result| result.map(|_| ()))
            .unwrap_or(Ok(())),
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

/// Register the three capture tools under the `crm` namespace.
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
    provider.register(BuiltinTool::new(
        "crm",
        "link_contact_company",
        "Link a lead to its contact and its company. The same conversation_id replays both edges.",
        link_schema(),
        Arc::new(move |caller, arguments| {
            let routes = Arc::clone(&routes);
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
