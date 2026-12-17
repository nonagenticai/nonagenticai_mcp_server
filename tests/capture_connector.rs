//! The conveyor capture tools and the Helpdesk ticket, over loopback stubs.
//!
//! Every test drives the handler functions directly with a [`ServiceClient`] pointed at a real
//! axum server on `127.0.0.1:0`, and reads back what the client put on the wire: the action
//! path, the JSON input, the `Idempotency-Key` and the `Authorization` scheme. No environment
//! mutation, no database.
//!
//! The idempotency assertions are the point: conveyor scopes a key to
//! `(tenant, action, key)`, so two writes of the same action under one key would replay the
//! first. Each logical write must therefore carry its own key.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use serde_json::{Value, json};

use mcp_server_rs::builtin::carebus::capture::{
    self, BoardConfig, Capture, CaptureRoutes, Handover,
};
use mcp_server_rs::builtin::carebus::{client, helpdesk};

// ── a loopback upstream that records every request ────────────────────────────────────────

#[derive(Clone)]
struct Stub {
    replies: Arc<Mutex<VecDeque<Reply>>>,
    requests: Arc<Mutex<Vec<Recorded>>>,
}

#[derive(Clone)]
struct Reply {
    status: StatusCode,
    body: Vec<u8>,
}

#[derive(Clone, Debug)]
struct Recorded {
    method: String,
    path: String,
    query: Option<String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

impl Stub {
    fn reply(&self, status: StatusCode, body: Value) {
        self.replies
            .lock()
            .expect("an unpoisoned stub")
            .push_back(Reply {
                status,
                body: serde_json::to_vec(&body).expect("a JSON reply"),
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
        replies: Arc::default(),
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
    let body = to_bytes(body, 8 * 1024 * 1024)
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
    stub.requests
        .lock()
        .expect("an unpoisoned stub")
        .push(Recorded {
            method: parts.method.as_str().to_owned(),
            path: parts.uri.path().to_owned(),
            query: parts.uri.query().map(str::to_owned),
            headers,
            body,
        });
    let reply = stub
        .replies
        .lock()
        .expect("an unpoisoned stub")
        .pop_front()
        .expect("a queued reply");
    (reply.status, reply.body).into_response()
}

// ── helpers ──────────────────────────────────────────────────────────────────────────────

fn conveyor(base: &str) -> client::ServiceClient {
    client::ServiceClient::new(
        base,
        Some("licence-token".to_owned()),
        Duration::from_secs_f64(client::DEFAULT_TIMEOUT_S),
    )
}

fn board() -> BoardConfig {
    BoardConfig {
        board_id: "board-1".to_owned(),
        list_id: "intake-1".to_owned(),
        source_field: "field-source".to_owned(),
        email_field: "field-email".to_owned(),
        company_field: "field-company".to_owned(),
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
    }
}

fn body_json(request: &Recorded) -> Value {
    serde_json::from_slice(&request.body).expect("a JSON request body")
}

fn key(request: &Recorded) -> String {
    request
        .headers
        .get("idempotency-key")
        .cloned()
        .unwrap_or_default()
}

fn action(request: &Recorded) -> String {
    request
        .path
        .trim_start_matches("/api/actions/")
        .trim_end_matches("/invocations")
        .to_owned()
}

fn by_key<'a>(requests: &'a [Recorded], wanted: &str) -> &'a Recorded {
    requests
        .iter()
        .find(|request| key(request) == wanted)
        .unwrap_or_else(|| panic!("no request with key {wanted}"))
}

// ── CRMCAP.1 ────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_captured_lead_creates_the_card_and_sets_three_fields() {
    let (base, stub) = local_server().await;
    for id in ["card-1", "value-1", "value-2", "value-3"] {
        stub.reply(StatusCode::CREATED, json!({ "output": { "id": id } }));
    }
    let capture = Capture {
        name: "Ada at Analytical Engines".to_owned(),
        source: "website-contact-form".to_owned(),
        email: "ada@analytical.example".to_owned(),
        company_name: "Analytical Engines".to_owned(),
        origin: None,
        landing_page: None,
        referrer: None,
        utm_source: None,
        utm_medium: None,
        utm_campaign: None,
        utm_term: None,
        utm_content: None,
    };
    let answer = capture::capture_lead(&conveyor(&base), &board(), &capture, "conv-1")
        .await
        .expect("the capture");

    assert_eq!(answer["card_id"], "card-1");
    let requests = stub.requests();
    assert_eq!(requests.len(), 4, "create plus three field values");

    assert_eq!(action(&requests[0]), "cards.create");
    assert_eq!(
        body_json(&requests[0])["input"],
        json!({
            "board_id": "board-1",
            "list_id": "intake-1",
            "name": "Ada at Analytical Engines",
            "card_type_code": "crm_lead",
        })
    );
    assert_eq!(key(&requests[0]), "carebus:conv-1");
    assert_eq!(
        requests[0].headers.get("authorization").map(String::as_str),
        Some("Bearer licence-token")
    );

    // The three writes run concurrently, so their arrival order is not fixed; compare by key.
    let fields: HashMap<String, (String, String)> = requests[1..]
        .iter()
        .map(|request| {
            let body = body_json(request);
            let input = &body["input"];
            (
                key(request),
                (
                    input["custom_field_id"]
                        .as_str()
                        .expect("a field id")
                        .to_owned(),
                    input["content"].as_str().expect("a value").to_owned(),
                ),
            )
        })
        .collect();
    assert_eq!(fields.len(), 3, "each field write has a distinct key");
    assert_eq!(
        fields,
        HashMap::from([
            (
                "carebus:conv-1:source".to_owned(),
                ("field-source".to_owned(), "website-contact-form".to_owned())
            ),
            (
                "carebus:conv-1:email".to_owned(),
                (
                    "field-email".to_owned(),
                    "ada@analytical.example".to_owned()
                )
            ),
            (
                "carebus:conv-1:company_name".to_owned(),
                ("field-company".to_owned(), "Analytical Engines".to_owned())
            ),
        ]),
        "each field value carries its own key"
    );
    for request in &requests[1..] {
        assert_eq!(action(request), "custom_fields.set_value");
        assert_eq!(body_json(request)["input"]["card_id"], "card-1");
    }
}

// ── CRMCAP.2 ────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_note_and_two_links_use_distinct_keys() {
    let (base, stub) = local_server().await;
    stub.reply(
        StatusCode::CREATED,
        json!({ "output": { "id": "comment-1" } }),
    );
    stub.reply(
        StatusCode::CREATED,
        json!({ "output": { "id": "link-contact" } }),
    );
    stub.reply(
        StatusCode::CREATED,
        json!({ "output": { "id": "link-company" } }),
    );

    let client = conveyor(&base);
    capture::add_note(&client, "lead-1", "asked about the wind tunnel", "conv-2")
        .await
        .expect("the note");
    let linked =
        capture::link_contact_company(&client, "lead-1", "contact-1", "company-1", "conv-2")
            .await
            .expect("the links");

    assert_eq!(linked["contact_link_id"], "link-contact");
    assert_eq!(linked["company_link_id"], "link-company");

    let requests = stub.requests();
    assert_eq!(requests.len(), 3);
    assert_eq!(action(&requests[0]), "cards.comment");
    assert_eq!(
        body_json(&requests[0])["input"]["body"],
        "asked about the wind tunnel"
    );
    assert_eq!(key(&requests[0]), "carebus:conv-2:note");

    for (request, target, suffix) in [
        (&requests[1], "contact-1", "contact"),
        (&requests[2], "company-1", "company"),
    ] {
        assert_eq!(action(request), "trace_links.create");
        let input = &body_json(request)["input"];
        assert_eq!(input["from_type"], "card");
        assert_eq!(input["from_id"], "lead-1");
        assert_eq!(input["to_type"], "card");
        assert_eq!(input["to_id"], target);
        assert_eq!(input["kind"], "traces");
        assert_eq!(key(request), format!("carebus:conv-2:{suffix}"));
    }
}

// ── CRMCAP.3 ────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_repeated_capture_sends_the_same_key_and_card() {
    let (base, stub) = local_server().await;
    for _ in 0..2 {
        stub.reply(StatusCode::CREATED, json!({ "output": { "id": "card-9" } }));
        for _ in 0..3 {
            stub.reply(StatusCode::OK, json!({ "output": {} }));
        }
    }
    let capture = Capture {
        name: "Kathleen at the Laboratory".to_owned(),
        source: "website-contact-form".to_owned(),
        email: "kathleen@langley.example".to_owned(),
        company_name: "Langley Research".to_owned(),
        origin: None,
        landing_page: None,
        referrer: None,
        utm_source: None,
        utm_medium: None,
        utm_campaign: None,
        utm_term: None,
        utm_content: None,
    };
    let client = conveyor(&base);
    let first = capture::capture_lead(&client, &board(), &capture, "conv-3")
        .await
        .expect("the first capture");
    let second = capture::capture_lead(&client, &board(), &capture, "conv-3")
        .await
        .expect("the retry");

    assert_eq!(first["card_id"], second["card_id"]);
    let requests = stub.requests();
    assert_eq!(requests.len(), 8, "two complete captures");
    let creates: Vec<&Recorded> = requests
        .iter()
        .filter(|request| action(request) == "cards.create")
        .collect();
    assert_eq!(creates.len(), 2);
    assert_eq!(key(creates[0]), key(creates[1]), "the retry reuses the key");
}

// ── CRMCAP.4 ────────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_helpdesk_ticket_uses_the_frappe_token_scheme_and_marks_the_conversation() {
    let (base, stub) = local_server().await;
    stub.reply(StatusCode::OK, json!({ "data": [] }));
    stub.reply(
        StatusCode::CREATED,
        json!({ "data": { "name": "HD-TICKET-0001", "subject": "Lab network down" } }),
    );
    let client = client::ServiceClient::with_frappe_token(
        &base,
        "api-key",
        "api-secret",
        Duration::from_secs_f64(client::DEFAULT_TIMEOUT_S),
    );
    let answer = helpdesk::create_ticket(
        &client,
        "Lab network down",
        "The wind tunnel network is unreachable since 09:00.",
        Some("kathleen@langley.example"),
        "conv-9",
    )
    .await
    .expect("the ticket");

    assert_eq!(answer["ticket_id"], "HD-TICKET-0001");
    assert_eq!(answer["replayed"], false);
    let requests = stub.requests();
    assert_eq!(requests.len(), 2, "one marker lookup, then the create");
    assert_eq!(requests[0].method, "GET");
    // The doctype has a space in its name; the wire form is percent-encoded, which is what the
    // axum stub records from `uri.path()`.
    assert_eq!(requests[0].path, "/api/resource/HD%20Ticket");
    let query = requests[0].query.as_deref().expect("a filter query");
    assert!(
        query.contains("conversation%3Acarebus%3Aconv-9"),
        "the lookup filters on the normalised conversation marker: {query}"
    );
    assert_eq!(requests[1].method, "POST");
    assert_eq!(requests[1].path, "/api/resource/HD%20Ticket");
    assert_eq!(
        requests[1].headers.get("authorization").map(String::as_str),
        Some("token api-key:api-secret"),
        "Frappe's scheme, never a bearer"
    );
    let body = body_json(&requests[1]);
    assert_eq!(body["subject"], "Lab network down");
    assert_eq!(body["raised_by"], "kathleen@langley.example");
    assert!(
        body["description"]
            .as_str()
            .expect("a description")
            .contains("[conversation:carebus:conv-9]"),
        "the marker is written: {body}"
    );
}

#[tokio::test]
async fn a_retried_helpdesk_ticket_returns_the_existing_one() {
    let (base, stub) = local_server().await;
    stub.reply(
        StatusCode::OK,
        json!({ "data": [{
            "name": "HD-TICKET-0007",
            "subject": "Lab network down",
            "description": "original\n\n[conversation:carebus:conv-7]"
        }] }),
    );
    let client = client::ServiceClient::with_frappe_token(
        &base,
        "api-key",
        "api-secret",
        Duration::from_secs_f64(client::DEFAULT_TIMEOUT_S),
    );
    let answer = helpdesk::create_ticket(&client, "Lab network down", "again", None, "conv-7")
        .await
        .expect("the replay");

    assert_eq!(answer["ticket_id"], "HD-TICKET-0007");
    assert_eq!(answer["replayed"], true);
    assert_eq!(
        stub.requests().len(),
        1,
        "a retried conversation is one lookup and no create"
    );
}

#[tokio::test]
async fn a_prefixed_conversation_id_is_not_prefixed_twice() {
    let (base, stub) = local_server().await;
    for id in ["card-1", "value-1", "value-2", "value-3"] {
        stub.reply(StatusCode::CREATED, json!({ "output": { "id": id } }));
    }
    let capture = Capture {
        name: "Ada".to_owned(),
        source: "s".to_owned(),
        email: "e@x.test".to_owned(),
        company_name: "c".to_owned(),
        origin: None,
        landing_page: None,
        referrer: None,
        utm_source: None,
        utm_medium: None,
        utm_campaign: None,
        utm_term: None,
        utm_content: None,
    };
    capture::capture_lead(&conveyor(&base), &board(), &capture, "carebus:conv-5")
        .await
        .expect("the capture");
    assert_eq!(
        key(&stub.requests()[0]),
        "carebus:conv-5",
        "the caller's prefixed id is used as-is"
    );
}

#[tokio::test]
async fn a_like_metacharacter_does_not_match_another_conversation() {
    let (base, stub) = local_server().await;
    // A ticket for conv-9 exists; the caller's id is conv_9. `_` in LIKE would match `-`,
    // so the coarse filter returns the row — the exact marker check must reject it.
    stub.reply(
        StatusCode::OK,
        json!({ "data": [{
            "name": "HD-TICKET-0009",
            "subject": "other",
            "description": "[conversation:carebus:conv-9]"
        }] }),
    );
    stub.reply(
        StatusCode::CREATED,
        json!({ "data": { "name": "HD-TICKET-0010" } }),
    );
    let client = client::ServiceClient::with_frappe_token(
        &base,
        "api-key",
        "api-secret",
        Duration::from_secs_f64(client::DEFAULT_TIMEOUT_S),
    );
    let answer = helpdesk::create_ticket(&client, "s", "d", None, "conv_9")
        .await
        .expect("the ticket");
    assert_eq!(
        answer["ticket_id"], "HD-TICKET-0010",
        "a new ticket, not conv-9's"
    );
    assert_eq!(answer["replayed"], false);
    assert_eq!(stub.requests().len(), 2, "lookup then create");
}

#[tokio::test]
async fn a_failed_lookup_creates_nothing() {
    let (base, stub) = local_server().await;
    stub.reply(StatusCode::INTERNAL_SERVER_ERROR, json!({ "exc": "boom" }));
    let client = client::ServiceClient::with_frappe_token(
        &base,
        "api-key",
        "api-secret",
        Duration::from_secs_f64(client::DEFAULT_TIMEOUT_S),
    );
    let error = helpdesk::create_ticket(&client, "s", "d", None, "conv-1")
        .await
        .expect_err("a failed lookup is an error");
    assert!(error.starts_with("[retryable]"), "{error}");
    assert_eq!(stub.requests().len(), 1, "no create after a failed lookup");
}

// ── the configuration refusal ───────────────────────────────────────────────────────────

#[test]
fn a_missing_helpdesk_half_is_named() {
    let error = client::helpdesk_from_lookup(&|key| match key {
        "HELPDESK_URL" => Some("http://helpdesk.test".to_owned()),
        _ => None,
    })
    .expect_err("a missing key is refused");
    assert!(error.contains("HELPDESK_API_KEY"), "{error}");
    assert!(error.starts_with("[permanent]"), "{error}");
}

// ── per-caller capture routes ───────────────────────────────────────────────────────────

const ROUTED_TENANT: &str = "11111111-1111-7111-8111-111111111111";
const OTHER_TENANT: &str = "22222222-2222-7222-8222-222222222222";

/// The deployment's lookup for a routed tenant: global variables plus one tenant route.
fn routed_env(base: &str, with_tenant_token: bool) -> impl Fn(&str) -> Option<String> + '_ {
    let base = base.to_owned();
    move |key: &str| match key {
        "CONVEYOR_URL" => Some(base.clone()),
        "CONVEYOR_TOKEN" => Some("global-token".to_owned()),
        "CONVEYOR_CRM_TENANTS" => Some(
            json!({
                ROUTED_TENANT: {
                    "board_id": "tenant-board",
                    "list_id": "tenant-intake",
                    "source_field": "tenant-source",
                    "email_field": "tenant-email",
                    "company_field": "tenant-company",
                    "token_env": "TENANT_CAPTURE_TOKEN",
                }
            })
            .to_string(),
        ),
        "TENANT_CAPTURE_TOKEN" if with_tenant_token => Some("tenant-token".to_owned()),
        "CONVEYOR_CRM_BOARD_ID" => Some("global-board".to_owned()),
        "CONVEYOR_CRM_LIST_ID" => Some("global-intake".to_owned()),
        "CONVEYOR_CRM_FIELD_SOURCE" => Some("global-source".to_owned()),
        "CONVEYOR_CRM_FIELD_EMAIL" => Some("global-email".to_owned()),
        "CONVEYOR_CRM_FIELD_COMPANY" => Some("global-company".to_owned()),
        _ => None,
    }
}

fn a_capture() -> Capture {
    Capture {
        name: "Ada at Analytical Engines".to_owned(),
        source: "website-contact-form".to_owned(),
        email: "ada@analytical.example".to_owned(),
        company_name: "Analytical Engines".to_owned(),
        origin: None,
        landing_page: None,
        referrer: None,
        utm_source: None,
        utm_medium: None,
        utm_campaign: None,
        utm_term: None,
        utm_content: None,
    }
}

#[tokio::test]
async fn a_mapped_tenant_writes_through_its_own_board_and_bearer() {
    let (base, stub) = local_server().await;
    for id in ["card-1", "value-1", "value-2", "value-3"] {
        stub.reply(StatusCode::CREATED, json!({ "output": { "id": id } }));
    }
    let get = routed_env(&base, true);
    let routes = CaptureRoutes::from_lookup(&get).expect("the routes parse");
    let target = routes
        .resolve(Some(ROUTED_TENANT), &get)
        .expect("the mapped route");

    assert_eq!(target.board.board_id, "tenant-board");
    assert_eq!(target.board.list_id, "tenant-intake");
    capture::capture_lead(&target.service, &target.board, &a_capture(), "conv-r1")
        .await
        .expect("the capture");

    let requests = stub.requests();
    assert_eq!(requests.len(), 4, "create plus three field values");
    assert_eq!(
        requests[0].headers.get("authorization").map(String::as_str),
        Some("Bearer tenant-token"),
        "the tenant's own bearer, never the global token"
    );
    assert_eq!(
        body_json(&requests[0])["input"]["board_id"],
        json!("tenant-board")
    );
    assert_eq!(
        body_json(&requests[0])["input"]["list_id"],
        json!("tenant-intake")
    );
    let mut field_ids: Vec<String> = requests[1..]
        .iter()
        .map(|request| body_json(request)["input"]["custom_field_id"].to_string())
        .collect();
    field_ids.sort();
    assert_eq!(
        field_ids,
        vec![
            json!("tenant-company").to_string(),
            json!("tenant-email").to_string(),
            json!("tenant-source").to_string(),
        ]
    );
    for request in &requests {
        let body = String::from_utf8_lossy(&request.body);
        assert!(!body.contains("global-board"), "{body}");
        assert!(!body.contains("global-source"), "{body}");
    }
}

#[tokio::test]
async fn an_unmapped_tenant_keeps_the_global_route() {
    let (base, stub) = local_server().await;
    for id in ["card-1", "value-1", "value-2", "value-3"] {
        stub.reply(StatusCode::CREATED, json!({ "output": { "id": id } }));
    }
    let get = routed_env(&base, true);
    let routes = CaptureRoutes::from_lookup(&get).expect("the routes parse");
    let target = routes
        .resolve(Some(OTHER_TENANT), &get)
        .expect("the global route");

    assert_eq!(target.board.board_id, "global-board");
    capture::capture_lead(&target.service, &target.board, &a_capture(), "conv-r2")
        .await
        .expect("the capture");
    let requests = stub.requests();
    assert_eq!(
        requests[0].headers.get("authorization").map(String::as_str),
        Some("Bearer global-token")
    );
    assert_eq!(
        body_json(&requests[0])["input"]["board_id"],
        json!("global-board")
    );
}

#[tokio::test]
async fn a_mapped_tenant_without_its_token_refuses_and_writes_nothing() {
    let (base, stub) = local_server().await;
    let get = routed_env(&base, false);
    let routes = CaptureRoutes::from_lookup(&get).expect("the routes parse");
    let error = routes
        .resolve(Some(ROUTED_TENANT), &get)
        .expect_err("no bearer, no capture");
    assert!(error.starts_with("[permanent]"), "{error}");
    assert!(error.contains("TENANT_CAPTURE_TOKEN"), "{error}");
    assert!(
        stub.requests().is_empty(),
        "no fallback write with the global token"
    );
}

#[test]
fn invalid_or_blank_route_configuration_is_refused() {
    let malformed = client_lookup("not json");
    let error = CaptureRoutes::from_lookup(&malformed).expect_err("malformed JSON is refused");
    assert!(error.starts_with("[permanent]"), "{error}");

    let blank_config = json!({
        ROUTED_TENANT: {
            "board_id": "b", "list_id": "l",
            "source_field": "s", "email_field": "e", "company_field": "c",
            "token_env": " ",
        }
    })
    .to_string();
    let blank_token = client_lookup(&blank_config);
    let error =
        CaptureRoutes::from_lookup(&blank_token).expect_err("a blank token variable is refused");
    assert!(error.contains("token_env"), "{error}");

    // A router built from a failed configuration refuses every caller, mapped or not.
    let refusing = CaptureRoutes::refusing(error);
    let error = refusing
        .resolve(Some(OTHER_TENANT), &malformed)
        .expect_err("a refusing router writes nothing");
    assert!(error.starts_with("[permanent]"), "{error}");
}

fn client_lookup(routes: &str) -> impl Fn(&str) -> Option<String> + '_ {
    move |key: &str| match key {
        "CONVEYOR_CRM_TENANTS" => Some(routes.to_owned()),
        _ => None,
    }
}

// ── the full lead record (D5) on a mapped route ─────────────────────────────────────────

/// A loopback upstream that answers by action, so the concurrent writes can arrive in any
/// order: `cards.create` returns a per-card-type id, `trace_links.create` an id derived from
/// the target. One contact-card create fails once when `fail_contact_once` is set.
#[derive(Clone, Default)]
struct Scripted {
    requests: Arc<Mutex<Vec<Recorded>>>,
    fail_contact_once: Arc<Mutex<bool>>,
}

async fn scripted_server(fail_contact_once: bool) -> (String, Scripted) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the scripted stub");
    let address = listener.local_addr().expect("a loopback address");
    let state = Scripted {
        requests: Arc::default(),
        fail_contact_once: Arc::new(Mutex::new(fail_contact_once)),
    };
    let app = Router::new()
        .fallback(any(scripted_handle))
        .with_state(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), state)
}

async fn scripted_handle(State(state): State<Scripted>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, 1024 * 1024)
        .await
        .expect("the body")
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
    state
        .requests
        .lock()
        .expect("an unpoisoned stub")
        .push(Recorded {
            method: parts.method.as_str().to_owned(),
            path: parts.uri.path().to_owned(),
            query: parts.uri.query().map(str::to_owned),
            headers,
            body: body.clone(),
        });
    let parsed: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
    let input = &parsed["input"];
    let action = parts
        .uri
        .path()
        .trim_start_matches("/api/actions/")
        .trim_end_matches("/invocations");
    let reply = match action {
        "cards.create" => {
            let card_type = input["card_type_code"].as_str().unwrap_or_default();
            if card_type == "crm_contact" {
                let mut fail = state.fail_contact_once.lock().expect("an unpoisoned flag");
                if *fail {
                    *fail = false;
                    return (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response();
                }
            }
            let id = match card_type {
                "crm_lead" => "lead-1",
                "crm_contact" => "contact-1",
                "crm_company" => "company-1",
                _ => "card-x",
            };
            json!({ "output": { "id": id } })
        }
        "trace_links.create" => {
            let target = input["to_id"].as_str().unwrap_or_default();
            json!({ "output": { "id": format!("link-{target}") } })
        }
        _ => json!({ "output": {} }),
    };
    (StatusCode::CREATED, axum::Json(reply)).into_response()
}

/// The deployment lookup with a full tenant route: conversation field and linked card types.
fn full_route_env(base: &str, with_tenant_token: bool) -> impl Fn(&str) -> Option<String> + '_ {
    let base = base.to_owned();
    move |key: &str| match key {
        "CONVEYOR_URL" => Some(base.clone()),
        "CONVEYOR_TOKEN" => Some("global-token".to_owned()),
        "CONVEYOR_CRM_TENANTS" => Some(
            json!({
                ROUTED_TENANT: {
                    "board_id": "tenant-board",
                    "list_id": "tenant-intake",
                    "source_field": "tenant-source",
                    "email_field": "tenant-email",
                    "company_field": "tenant-company",
                    "conversation_field": "tenant-conversation",
                    "origin_field": "tenant-origin",
                    "landing_page_field": "tenant-landing",
                    "referrer_field": "tenant-referrer",
                    "utm_source_field": "tenant-utm-source",
                    "utm_medium_field": "tenant-utm-medium",
                    "utm_campaign_field": "tenant-utm-campaign",
                    "utm_term_field": "tenant-utm-term",
                    "utm_content_field": "tenant-utm-content",
                    "contact_card_type": "crm_contact",
                    "company_card_type": "crm_company",
                    "token_env": "TENANT_CAPTURE_TOKEN",
                }
            })
            .to_string(),
        ),
        "TENANT_CAPTURE_TOKEN" if with_tenant_token => Some("tenant-token".to_owned()),
        "CONVEYOR_CRM_BOARD_ID" => Some("global-board".to_owned()),
        "CONVEYOR_CRM_LIST_ID" => Some("global-intake".to_owned()),
        "CONVEYOR_CRM_FIELD_SOURCE" => Some("global-source".to_owned()),
        "CONVEYOR_CRM_FIELD_EMAIL" => Some("global-email".to_owned()),
        "CONVEYOR_CRM_FIELD_COMPANY" => Some("global-company".to_owned()),
        _ => None,
    }
}

/// @verify=CAPTURE-COMPLETE.1
#[tokio::test]
async fn mapped_route_captures_lead_contact_and_company() {
    let (base, server) = scripted_server(false).await;
    let get = full_route_env(&base, true);
    let routes = CaptureRoutes::from_lookup(&get).expect("the routes parse");
    let target = routes
        .resolve(Some(ROUTED_TENANT), &get)
        .expect("the mapped route");

    let answer = capture::capture_lead(&target.service, &target.board, &a_capture(), "conv-f1")
        .await
        .expect("the capture");

    assert_eq!(answer["card_id"], json!("lead-1"));
    assert_eq!(answer["contact_id"], json!("contact-1"));
    assert_eq!(answer["company_id"], json!("company-1"));
    assert_eq!(answer["contact_link_id"], json!("link-contact-1"));
    assert_eq!(answer["company_link_id"], json!("link-company-1"));
    assert_eq!(answer["conversation_id"], json!("conv-f1"));
    assert_eq!(answer["board_id"], json!("tenant-board"));

    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    assert_eq!(
        requests.len(),
        9,
        "lead create, three fields, conversation field, two linked cards, two links"
    );
    for request in &requests {
        assert_eq!(
            request.headers.get("authorization").map(String::as_str),
            Some("Bearer tenant-token"),
            "the tenant's bearer"
        );
        let body = String::from_utf8_lossy(&request.body);
        for forbidden in ["global-board", "global-source", "global-token"] {
            assert!(!body.contains(forbidden), "{forbidden} in {body}");
        }
    }

    let mut keys: Vec<String> = requests.iter().map(key).collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "carebus:conv-f1",
            "carebus:conv-f1:company_card",
            "carebus:conv-f1:company_link",
            "carebus:conv-f1:company_name",
            "carebus:conv-f1:contact_card",
            "carebus:conv-f1:contact_link",
            "carebus:conv-f1:conversation",
            "carebus:conv-f1:email",
            "carebus:conv-f1:source",
        ],
        "each write has its own stable key"
    );

    let lead = by_key(&requests, "carebus:conv-f1");
    assert_eq!(action(lead), "cards.create");
    assert_eq!(
        body_json(lead)["input"]["card_type_code"],
        json!("crm_lead")
    );
    assert_eq!(body_json(lead)["input"]["board_id"], json!("tenant-board"));
    assert_eq!(body_json(lead)["input"]["list_id"], json!("tenant-intake"));

    let contact = by_key(&requests, "carebus:conv-f1:contact_card");
    assert_eq!(action(contact), "cards.create");
    assert_eq!(
        body_json(contact)["input"]["card_type_code"],
        json!("crm_contact")
    );
    assert_eq!(
        body_json(contact)["input"]["name"],
        json!("Ada at Analytical Engines")
    );
    assert_eq!(
        body_json(contact)["input"]["board_id"],
        json!("tenant-board")
    );

    let company = by_key(&requests, "carebus:conv-f1:company_card");
    assert_eq!(action(company), "cards.create");
    assert_eq!(
        body_json(company)["input"]["card_type_code"],
        json!("crm_company")
    );
    assert_eq!(
        body_json(company)["input"]["name"],
        json!("Analytical Engines")
    );

    let conversation = by_key(&requests, "carebus:conv-f1:conversation");
    assert_eq!(action(conversation), "custom_fields.set_value");
    assert_eq!(body_json(conversation)["input"]["card_id"], json!("lead-1"));
    assert_eq!(
        body_json(conversation)["input"]["custom_field_id"],
        json!("tenant-conversation")
    );
    assert_eq!(
        body_json(conversation)["input"]["content"],
        json!("conv-f1")
    );

    let contact_link = by_key(&requests, "carebus:conv-f1:contact_link");
    assert_eq!(action(contact_link), "trace_links.create");
    assert_eq!(
        body_json(contact_link)["input"],
        json!({
            "from_type": "card", "from_id": "lead-1",
            "to_type": "card", "to_id": "contact-1",
            "kind": "traces",
        })
    );
    let company_link = by_key(&requests, "carebus:conv-f1:company_link");
    assert_eq!(action(company_link), "trace_links.create");
    assert_eq!(
        body_json(company_link)["input"],
        json!({
            "from_type": "card", "from_id": "lead-1",
            "to_type": "card", "to_id": "company-1",
            "kind": "traces",
        })
    );

    for (wanted, field, value) in [
        (
            "carebus:conv-f1:source",
            "tenant-source",
            "website-contact-form",
        ),
        (
            "carebus:conv-f1:email",
            "tenant-email",
            "ada@analytical.example",
        ),
        (
            "carebus:conv-f1:company_name",
            "tenant-company",
            "Analytical Engines",
        ),
    ] {
        let request = by_key(&requests, wanted);
        assert_eq!(action(request), "custom_fields.set_value");
        assert_eq!(body_json(request)["input"]["card_id"], json!("lead-1"));
        assert_eq!(body_json(request)["input"]["custom_field_id"], json!(field));
        assert_eq!(body_json(request)["input"]["content"], json!(value));
    }
}

/// @verify=CAPTURE-COMPLETE.2
#[tokio::test]
async fn retry_after_partial_capture_completes_once() {
    let (base, server) = scripted_server(true).await;
    let get = full_route_env(&base, true);
    let routes = CaptureRoutes::from_lookup(&get).expect("the routes parse");
    let target = routes
        .resolve(Some(ROUTED_TENANT), &get)
        .expect("the mapped route");

    let error = capture::capture_lead(&target.service, &target.board, &a_capture(), "conv-f2")
        .await
        .expect_err("the contact card fails once");
    assert!(error.starts_with("[retryable]"), "{error}");
    assert!(error.contains("lead-1"), "{error}");
    assert!(error.contains("retry the same conversation id"), "{error}");

    let answer = capture::capture_lead(&target.service, &target.board, &a_capture(), "conv-f2")
        .await
        .expect("the retry completes the capture");
    assert_eq!(answer["card_id"], json!("lead-1"));
    assert_eq!(answer["contact_id"], json!("contact-1"));
    assert_eq!(answer["company_id"], json!("company-1"));
    assert_eq!(answer["contact_link_id"], json!("link-contact-1"));
    assert_eq!(answer["company_link_id"], json!("link-company-1"));

    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    let mut by_key: HashMap<String, Vec<&Recorded>> = HashMap::new();
    for request in &requests {
        by_key.entry(key(request)).or_default().push(request);
    }
    assert_eq!(
        by_key.len(),
        9,
        "one key per logical write across both attempts"
    );
    for (wanted, rows) in &by_key {
        let actions: Vec<String> = rows.iter().map(|request| action(request)).collect();
        assert!(
            actions.windows(2).all(|pair| pair[0] == pair[1]),
            "key {wanted} covers one action: {actions:?}"
        );
        let first = body_json(rows[0])["input"].clone();
        for row in &rows[1..] {
            assert_eq!(
                body_json(row)["input"],
                first,
                "key {wanted} replays the same input"
            );
        }
    }
    assert_eq!(
        by_key["carebus:conv-f2:contact_card"].len(),
        2,
        "the failed contact create and its replay share one key"
    );
    assert_eq!(
        by_key["carebus:conv-f2:contact_link"].len(),
        1,
        "links run only once the round succeeded"
    );
}

/// @verify=CAPTURE-COMPLETE.3
#[tokio::test]
async fn unmapped_caller_keeps_global_capture_behaviour() {
    let (base, server) = scripted_server(false).await;
    let get = full_route_env(&base, true);
    let routes = CaptureRoutes::from_lookup(&get).expect("the routes parse");
    let target = routes
        .resolve(Some(OTHER_TENANT), &get)
        .expect("the global route");
    assert_eq!(target.board.board_id, "global-board");
    assert!(target.board.conversation_field.is_none());
    assert!(target.board.contact_card_type.is_none());
    assert!(target.board.company_card_type.is_none());

    capture::capture_lead(&target.service, &target.board, &a_capture(), "conv-f3")
        .await
        .expect("the capture");
    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    assert_eq!(requests.len(), 4, "the lead plus the three fields only");
    let creates: Vec<&Recorded> = requests
        .iter()
        .filter(|request| action(request) == "cards.create")
        .collect();
    assert_eq!(creates.len(), 1, "no contact or company card is created");
    assert_eq!(
        body_json(creates[0])["input"]["card_type_code"],
        json!("crm_lead")
    );
    assert_eq!(
        body_json(creates[0])["input"]["board_id"],
        json!("global-board")
    );
    for request in &requests {
        assert_eq!(
            request.headers.get("authorization").map(String::as_str),
            Some("Bearer global-token")
        );
        assert_ne!(action(request), "trace_links.create");
        let body = String::from_utf8_lossy(&request.body);
        assert!(!body.contains("tenant-conversation"), "{body}");
    }
}

/// @verify=CAPTURE-COMPLETE.5
#[tokio::test]
async fn mapped_route_without_bearer_refuses_and_sends_nothing() {
    let (base, server) = scripted_server(false).await;
    let get = full_route_env(&base, false);
    let routes = CaptureRoutes::from_lookup(&get).expect("the routes parse");
    let error = routes
        .resolve(Some(ROUTED_TENANT), &get)
        .expect_err("no bearer, no capture");
    assert!(error.starts_with("[permanent]"), "{error}");
    assert!(error.contains("TENANT_CAPTURE_TOKEN"), "{error}");
    assert!(
        server
            .requests
            .lock()
            .expect("an unpoisoned stub")
            .is_empty(),
        "no request reaches conveyor and no fallback write happens"
    );
}

#[test]
fn a_blank_optional_route_field_is_refused() {
    let config = json!({
        ROUTED_TENANT: {
            "board_id": "b", "list_id": "l",
            "source_field": "s", "email_field": "e", "company_field": "c",
            "conversation_field": " ",
            "token_env": "TENANT_CAPTURE_TOKEN",
        }
    })
    .to_string();
    let lookup = client_lookup(&config);
    let error =
        CaptureRoutes::from_lookup(&lookup).expect_err("a blank conversation field is refused");
    assert!(error.starts_with("[permanent]"), "{error}");
    assert!(error.contains("conversation_field"), "{error}");
}

// ── website chat handover recording ──────────────────────────────────────────────────────

/// A deterministic upstream for handover and attribution tests: `cards.create` returns a fixed
/// card id, `cards.comment` a fixed comment id, and an optional key suffix fails once with a 500
/// so partial-write retries can be exercised.
#[derive(Clone, Default)]
struct HandoverStub {
    requests: Arc<Mutex<Vec<Recorded>>>,
    fail_suffix_once: Arc<Mutex<Option<String>>>,
}

async fn handover_server(fail_suffix_once: Option<&str>) -> (String, HandoverStub) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the handover stub");
    let address = listener.local_addr().expect("a loopback address");
    let state = HandoverStub {
        requests: Arc::default(),
        fail_suffix_once: Arc::new(Mutex::new(fail_suffix_once.map(str::to_owned))),
    };
    let app = Router::new()
        .fallback(any(handover_handle))
        .with_state(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (format!("http://{address}"), state)
}

async fn handover_handle(State(state): State<HandoverStub>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, 1024 * 1024)
        .await
        .expect("the body")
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
    let recorded = Recorded {
        method: parts.method.as_str().to_owned(),
        path: parts.uri.path().to_owned(),
        query: parts.uri.query().map(str::to_owned),
        headers,
        body: body.clone(),
    };
    let key = recorded
        .headers
        .get("idempotency-key")
        .cloned()
        .unwrap_or_default();
    state
        .requests
        .lock()
        .expect("an unpoisoned stub")
        .push(recorded);
    let should_fail = {
        let fail = state.fail_suffix_once.lock().expect("an unpoisoned flag");
        fail.as_deref()
            .map(|suffix| key.ends_with(suffix))
            .unwrap_or(false)
    };
    if should_fail {
        *state.fail_suffix_once.lock().expect("an unpoisoned flag") = None;
        return (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response();
    }
    let action = parts
        .uri
        .path()
        .trim_start_matches("/api/actions/")
        .trim_end_matches("/invocations");
    let reply = match action {
        "cards.create" => json!({ "output": { "id": "handover-card-1" } }),
        "cards.comment" => json!({ "output": { "id": "handover-comment-1" } }),
        _ => json!({ "output": {} }),
    };
    (StatusCode::CREATED, axum::Json(reply)).into_response()
}

fn a_handover() -> Handover {
    Handover {
        conversation_id: "conv-h1".to_owned(),
        handover_id: Some("h-1".to_owned()),
        reason: Some("billing question".to_owned()),
        name: Some("Ada".to_owned()),
        email: Some("ada@analytical.example".to_owned()),
        company_name: Some("Analytical Engines".to_owned()),
        subject: Some("Invoice copy".to_owned()),
        summary: Some("Asked for a copy of invoice 42".to_owned()),
        origin: None,
        landing_page: None,
        referrer: None,
        utm_source: None,
        utm_medium: None,
        utm_campaign: None,
        utm_term: None,
        utm_content: None,
    }
}

fn handover_board() -> BoardConfig {
    BoardConfig {
        conversation_field: Some("field-conversation".to_owned()),
        ..board()
    }
}

/// @verify=HANDOVER-CRM.1
#[tokio::test]
async fn a_recorded_handover_creates_card_fields_and_comment_with_distinct_keys() {
    let (base, server) = handover_server(None).await;
    let answer = capture::record_handover(&conveyor(&base), &handover_board(), &a_handover())
        .await
        .expect("the handover");
    assert_eq!(
        answer,
        json!({
            "card_id": "handover-card-1",
            "comment_id": "handover-comment-1",
            "board_id": "board-1",
            "conversation_id": "conv-h1",
            "handover_id": "h-1",
            "idempotency_key": "carebus:conv-h1:handover:h-1",
        })
    );

    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    assert_eq!(requests.len(), 6, "create, four fields and the comment");
    let creates: Vec<&Recorded> = requests
        .iter()
        .filter(|request| action(request) == "cards.create")
        .collect();
    assert_eq!(creates.len(), 1);
    let create = creates[0];
    assert_eq!(key(create), "carebus:conv-h1:handover:h-1");
    let input = &body_json(create)["input"];
    assert_eq!(input["board_id"], json!("board-1"));
    assert_eq!(input["list_id"], json!("intake-1"));
    assert_eq!(input["card_type_code"], json!("crm_lead"));
    assert_eq!(input["name"], json!("Website handover h-1: Invoice copy"));
    assert_eq!(
        input["meta"],
        json!({
            "handover_id": "h-1",
            "conversation_id": "conv-h1",
            "reason": "billing question",
            "source": "website_chat_handover",
        })
    );
    let description = input["description"].as_str().expect("a description");
    for fact in [
        "Handover: h-1",
        "Reason: billing question",
        "Conversation: conv-h1",
        "Name: Ada",
        "Email: ada@analytical.example",
        "Company: Analytical Engines",
        "Subject: Invoice copy",
        "Summary: Asked for a copy of invoice 42",
    ] {
        assert!(
            description.contains(fact),
            "{fact} missing from {description}"
        );
    }

    let fields: HashMap<String, (String, String)> = requests
        .iter()
        .filter(|request| action(request) == "custom_fields.set_value")
        .map(|request| {
            let input = &body_json(request)["input"];
            (
                key(request),
                (
                    input["custom_field_id"]
                        .as_str()
                        .expect("a field id")
                        .to_owned(),
                    input["content"].as_str().expect("a value").to_owned(),
                ),
            )
        })
        .collect();
    assert_eq!(
        fields,
        HashMap::from([
            (
                "carebus:conv-h1:handover:h-1:source".to_owned(),
                (
                    "field-source".to_owned(),
                    "website_chat_handover".to_owned()
                )
            ),
            (
                "carebus:conv-h1:handover:h-1:email".to_owned(),
                (
                    "field-email".to_owned(),
                    "ada@analytical.example".to_owned()
                )
            ),
            (
                "carebus:conv-h1:handover:h-1:company_name".to_owned(),
                ("field-company".to_owned(), "Analytical Engines".to_owned())
            ),
            (
                "carebus:conv-h1:handover:h-1:conversation".to_owned(),
                ("field-conversation".to_owned(), "conv-h1".to_owned())
            ),
        ])
    );
    let comment = by_key(&requests, "carebus:conv-h1:handover:h-1:comment");
    assert_eq!(action(comment), "cards.comment");
    assert_eq!(
        body_json(comment)["input"],
        json!({
            "id": "handover-card-1",
            "body": "Website chat handover h-1 (billing question): Asked for a copy of invoice 42",
        })
    );
    for request in &requests {
        assert_eq!(
            request.headers.get("authorization").map(String::as_str),
            Some("Bearer licence-token")
        );
    }
}

/// @verify=HANDOVER-CRM.2
#[tokio::test]
async fn an_anonymous_handover_records_only_the_source_field_and_no_comment() {
    let (base, server) = handover_server(None).await;
    let handover = Handover {
        conversation_id: "conv-anon".to_owned(),
        handover_id: None,
        reason: None,
        name: None,
        email: None,
        company_name: None,
        subject: None,
        summary: None,
        origin: None,
        landing_page: None,
        referrer: None,
        utm_source: None,
        utm_medium: None,
        utm_campaign: None,
        utm_term: None,
        utm_content: None,
    };
    let answer = capture::record_handover(&conveyor(&base), &board(), &handover)
        .await
        .expect("the handover");
    assert_eq!(answer["card_id"], json!("handover-card-1"));
    assert_eq!(answer["comment_id"], Value::Null);
    assert_eq!(answer["handover_id"], Value::Null);
    assert_eq!(
        answer["idempotency_key"],
        json!("carebus:conv-anon:handover:latest")
    );

    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    assert_eq!(requests.len(), 2, "create plus the source field only");
    let create = by_key(&requests, "carebus:conv-anon:handover:latest");
    assert_eq!(action(create), "cards.create");
    assert_eq!(
        body_json(create)["input"]["name"],
        json!("Website handover: conv-anon")
    );
    assert_eq!(
        body_json(create)["input"]["meta"],
        json!({
            "conversation_id": "conv-anon",
            "source": "website_chat_handover",
        })
    );
    assert_eq!(
        body_json(create)["input"]["description"],
        json!("Conversation: conv-anon")
    );
    let source = by_key(&requests, "carebus:conv-anon:handover:latest:source");
    assert_eq!(action(source), "custom_fields.set_value");
    assert_eq!(
        body_json(source)["input"]["custom_field_id"],
        json!("field-source")
    );
    assert_eq!(
        body_json(source)["input"]["content"],
        json!("website_chat_handover")
    );
    assert!(
        requests
            .iter()
            .all(|request| action(request) != "cards.comment"),
        "no comment without subject, summary or reason"
    );
}

/// @verify=HANDOVER-CRM.5
#[tokio::test]
async fn a_wire_party_id_is_not_written_as_the_visitor_name() {
    let (base, server) = handover_server(None).await;
    let handover = Handover {
        conversation_id: "conv-wire".to_owned(),
        handover_id: Some("h-wire".to_owned()),
        reason: Some("customer_asked".to_owned()),
        name: Some("wc:32e23aa0-3613-4634-b651-6ac82eb2984b".to_owned()),
        email: None,
        company_name: None,
        subject: Some("Please connect me to a human".to_owned()),
        summary: None,
        origin: None,
        landing_page: None,
        referrer: None,
        utm_source: None,
        utm_medium: None,
        utm_campaign: None,
        utm_term: None,
        utm_content: None,
    };
    capture::record_handover(&conveyor(&base), &board(), &handover)
        .await
        .expect("the handover");
    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    let create = by_key(&requests, "carebus:conv-wire:handover:h-wire");
    assert_eq!(
        body_json(create)["input"]["name"],
        json!("Website handover h-wire: Please connect me to a human")
    );
    let create_body = body_json(create);
    let description = create_body["input"]["description"]
        .as_str()
        .expect("description");
    assert!(!description.contains("wc:"), "{description}");
    assert!(!description.contains("Name:"), "{description}");
}

/// @verify=HANDOVER-CRM.6
#[tokio::test]
async fn a_transient_partial_handover_failure_is_retried_in_the_call() {
    let (base, server) = handover_server(Some(":email")).await;
    let handover = a_handover();
    let answer = capture::record_handover_retrying(&conveyor(&base), &handover_board(), &handover)
        .await
        .expect("the retry finishes the handover");
    assert_eq!(answer["card_id"], json!("handover-card-1"));
    assert_eq!(answer["comment_id"], json!("handover-comment-1"));
    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    let creates = requests
        .iter()
        .filter(|request| action(request) == "cards.create")
        .count();
    assert_eq!(creates, 2, "the create replays under the same key");
    let emails = requests
        .iter()
        .filter(|request| key(request).ends_with(":email"))
        .count();
    assert_eq!(emails, 2, "the failed field is retried");
}

/// @verify=HANDOVER-CRM.3
#[tokio::test]
async fn handover_keys_fall_back_to_latest_and_never_double_prefix() {
    let (base, server) = handover_server(None).await;
    let client = conveyor(&base);
    let absent = Handover {
        conversation_id: "carebus:conv-key".to_owned(),
        handover_id: Some("   ".to_owned()),
        reason: Some("needs a person".to_owned()),
        name: None,
        email: None,
        company_name: None,
        subject: Some("Callback".to_owned()),
        summary: None,
        origin: None,
        landing_page: None,
        referrer: None,
        utm_source: None,
        utm_medium: None,
        utm_campaign: None,
        utm_term: None,
        utm_content: None,
    };
    capture::record_handover(&client, &board(), &absent)
        .await
        .expect("blank handover id uses latest");
    let prefixed = Handover {
        conversation_id: "carebus:conv-key2".to_owned(),
        handover_id: Some("handover: h-7 ".to_owned()),
        reason: None,
        name: Some("Ada".to_owned()),
        email: None,
        company_name: None,
        subject: None,
        summary: None,
        origin: None,
        landing_page: None,
        referrer: None,
        utm_source: None,
        utm_medium: None,
        utm_campaign: None,
        utm_term: None,
        utm_content: None,
    };
    capture::record_handover(&client, &board(), &prefixed)
        .await
        .expect("prefixed ids are not repeated");

    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    let keys: Vec<String> = requests.iter().map(key).collect();
    for wanted in [
        "carebus:conv-key:handover:latest",
        "carebus:conv-key:handover:latest:source",
        "carebus:conv-key:handover:latest:comment",
        "carebus:conv-key2:handover:h-7",
        "carebus:conv-key2:handover:h-7:source",
    ] {
        assert!(
            keys.contains(&wanted.to_owned()),
            "{wanted} missing from {keys:?}"
        );
    }
    for value in &keys {
        assert!(!value.is_empty());
        assert!(!value.contains("carebus:carebus:"), "{value}");
        assert!(!value.contains("handover:handover:"), "{value}");
    }
}

/// @verify=HANDOVER-CRM.4
#[tokio::test]
async fn a_partial_handover_failure_retries_under_the_same_keys() {
    let (base, server) = handover_server(Some(":email")).await;
    let client = conveyor(&base);
    let handover = a_handover();
    let error = capture::record_handover(&client, &handover_board(), &handover)
        .await
        .expect_err("the email write fails once");
    assert!(error.starts_with("[retryable]"), "{error}");
    assert!(error.contains("handover-card-1"), "{error}");
    assert!(error.contains("conversation_id"), "{error}");
    assert!(error.contains("handover_id"), "{error}");
    assert!(error.contains("retry"), "{error}");

    let answer = capture::record_handover(&client, &handover_board(), &handover)
        .await
        .expect("the retry completes the handover");
    assert_eq!(answer["card_id"], json!("handover-card-1"));
    assert_eq!(answer["comment_id"], json!("handover-comment-1"));
    assert_eq!(
        answer["idempotency_key"],
        json!("carebus:conv-h1:handover:h-1")
    );

    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    let mut grouped: HashMap<String, Vec<&Recorded>> = HashMap::new();
    for request in &requests {
        grouped.entry(key(request)).or_default().push(request);
    }
    assert_eq!(
        grouped.len(),
        6,
        "one key per logical write across both attempts"
    );
    for (wanted, rows) in &grouped {
        let actions: Vec<String> = rows.iter().map(|request| action(request)).collect();
        assert!(
            actions.windows(2).all(|pair| pair[0] == pair[1]),
            "key {wanted} covers one action: {actions:?}"
        );
        let first = body_json(rows[0])["input"].clone();
        for row in &rows[1..] {
            assert_eq!(
                body_json(row)["input"],
                first,
                "key {wanted} replays the same input"
            );
        }
    }
    assert_eq!(
        grouped["carebus:conv-h1:handover:h-1:email"].len(),
        2,
        "the failed email write and its replay share one key"
    );
    assert_eq!(
        grouped["carebus:conv-h1:handover:h-1"].len(),
        2,
        "the create replays under the same key"
    );
}

/// @verify=HANDOVER-CRM.5
#[tokio::test]
async fn resolve_mapped_uses_the_global_board_when_the_tenant_map_is_empty() {
    let (base, _server) = handover_server(None).await;
    let get = global_env(&base);
    let routes = CaptureRoutes::from_lookup(&get).expect("empty routes");
    for tenant in [Some(OTHER_TENANT), None] {
        let target = routes
            .resolve_mapped(tenant, &get)
            .expect("single-tenant global route");
        assert_eq!(target.board.board_id, "global-board");
    }
}

/// @verify=HANDOVER-CRM.6
#[tokio::test]
async fn resolve_mapped_refuses_an_unmapped_tenant_when_the_map_is_configured() {
    let (base, server) = handover_server(None).await;
    let get = full_route_env(&base, true);
    let routes = CaptureRoutes::from_lookup(&get).expect("the routes parse");
    let mapped = routes
        .resolve_mapped(Some(ROUTED_TENANT), &get)
        .expect("the mapped route");
    assert_eq!(mapped.board.board_id, "tenant-board");

    let error = routes
        .resolve_mapped(Some(OTHER_TENANT), &get)
        .expect_err("an unmapped tenant has no handover route");
    assert!(error.starts_with("[permanent]"), "{error}");
    assert!(error.contains("CONVEYOR_CRM_TENANTS"), "{error}");
    assert!(error.contains(OTHER_TENANT), "{error}");

    let error = routes
        .resolve_mapped(None, &get)
        .expect_err("a caller without a tenant has no handover route");
    assert!(error.starts_with("[permanent]"), "{error}");
    assert!(
        server
            .requests
            .lock()
            .expect("an unpoisoned stub")
            .is_empty(),
        "no request falls back to the global board"
    );
}

fn global_env(base: &str) -> impl Fn(&str) -> Option<String> + '_ {
    let base = base.to_owned();
    move |key: &str| match key {
        "CONVEYOR_URL" => Some(base.clone()),
        "CONVEYOR_TOKEN" => Some("global-token".to_owned()),
        "CONVEYOR_CRM_BOARD_ID" => Some("global-board".to_owned()),
        "CONVEYOR_CRM_LIST_ID" => Some("global-intake".to_owned()),
        "CONVEYOR_CRM_FIELD_SOURCE" => Some("global-source".to_owned()),
        "CONVEYOR_CRM_FIELD_EMAIL" => Some("global-email".to_owned()),
        "CONVEYOR_CRM_FIELD_COMPANY" => Some("global-company".to_owned()),
        _ => None,
    }
}

// ── website attribution on the lead capture ──────────────────────────────────────────────

fn attributed_capture() -> Capture {
    Capture {
        name: "Ada at Analytical Engines".to_owned(),
        source: "website-contact-form".to_owned(),
        email: "ada@analytical.example".to_owned(),
        company_name: "Analytical Engines".to_owned(),
        origin: Some("website".to_owned()),
        landing_page: Some("/pricing".to_owned()),
        referrer: Some("https://search.example/".to_owned()),
        utm_source: Some("newsletter".to_owned()),
        utm_medium: Some("email".to_owned()),
        utm_campaign: Some("spring".to_owned()),
        utm_term: Some("crm".to_owned()),
        utm_content: Some("hero-cta".to_owned()),
    }
}

fn attributed_board() -> BoardConfig {
    BoardConfig {
        origin_field: Some("field-origin".to_owned()),
        landing_page_field: Some("field-landing".to_owned()),
        referrer_field: Some("field-referrer".to_owned()),
        utm_source_field: Some("field-utm-source".to_owned()),
        utm_medium_field: Some("field-utm-medium".to_owned()),
        utm_campaign_field: Some("field-utm-campaign".to_owned()),
        utm_term_field: Some("field-utm-term".to_owned()),
        utm_content_field: Some("field-utm-content".to_owned()),
        ..board()
    }
}

/// @verify=CAPTURE-ATTRIBUTION.1
#[tokio::test]
async fn a_mapped_route_records_website_attribution_fields_with_distinct_keys() {
    let (base, server) = scripted_server(false).await;
    let get = full_route_env(&base, true);
    let routes = CaptureRoutes::from_lookup(&get).expect("the routes parse");
    let target = routes
        .resolve(Some(ROUTED_TENANT), &get)
        .expect("the mapped route");

    let answer = capture::capture_lead(
        &target.service,
        &target.board,
        &attributed_capture(),
        "conv-a1",
    )
    .await
    .expect("the capture");
    assert_eq!(answer["card_id"], json!("lead-1"));

    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    assert_eq!(
        requests.len(),
        17,
        "base lead record plus eight attribution fields"
    );
    for (wanted, field, value) in [
        ("carebus:conv-a1:origin", "tenant-origin", "website"),
        ("carebus:conv-a1:landing_page", "tenant-landing", "/pricing"),
        (
            "carebus:conv-a1:referrer",
            "tenant-referrer",
            "https://search.example/",
        ),
        (
            "carebus:conv-a1:utm_source",
            "tenant-utm-source",
            "newsletter",
        ),
        ("carebus:conv-a1:utm_medium", "tenant-utm-medium", "email"),
        (
            "carebus:conv-a1:utm_campaign",
            "tenant-utm-campaign",
            "spring",
        ),
        ("carebus:conv-a1:utm_term", "tenant-utm-term", "crm"),
        (
            "carebus:conv-a1:utm_content",
            "tenant-utm-content",
            "hero-cta",
        ),
    ] {
        let request = by_key(&requests, wanted);
        assert_eq!(action(request), "custom_fields.set_value");
        assert_eq!(body_json(request)["input"]["card_id"], json!("lead-1"));
        assert_eq!(body_json(request)["input"]["custom_field_id"], json!(field));
        assert_eq!(body_json(request)["input"]["content"], json!(value));
    }
}

/// @verify=CAPTURE-ATTRIBUTION.2
#[tokio::test]
async fn absent_or_blank_attribution_writes_nothing() {
    let (base, server) = scripted_server(false).await;
    let get = full_route_env(&base, true);
    let routes = CaptureRoutes::from_lookup(&get).expect("the routes parse");
    let target = routes
        .resolve(Some(ROUTED_TENANT), &get)
        .expect("the mapped route");
    let capture = Capture {
        name: "Ada at Analytical Engines".to_owned(),
        source: "website-contact-form".to_owned(),
        email: "ada@analytical.example".to_owned(),
        company_name: "Analytical Engines".to_owned(),
        origin: None,
        landing_page: Some("   ".to_owned()),
        referrer: None,
        utm_source: Some(String::new()),
        utm_medium: None,
        utm_campaign: None,
        utm_term: Some("   ".to_owned()),
        utm_content: None,
    };
    capture::capture_lead(&target.service, &target.board, &capture, "conv-a2")
        .await
        .expect("the capture");
    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    assert_eq!(
        requests.len(),
        9,
        "no attribution writes for absent or blank values"
    );
    for suffix in [
        "origin",
        "landing_page",
        "referrer",
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
    ] {
        let wanted = format!("carebus:conv-a2:{suffix}");
        assert!(
            requests.iter().all(|request| key(request) != wanted),
            "unexpected attribution write {wanted}"
        );
    }
}

/// @verify=CAPTURE-ATTRIBUTION.3
#[tokio::test]
async fn attribution_is_a_no_op_when_the_route_configures_no_field() {
    let (base, server) = scripted_server(false).await;
    capture::capture_lead(&conveyor(&base), &board(), &attributed_capture(), "conv-a3")
        .await
        .expect("the capture");
    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    assert_eq!(
        requests.len(),
        4,
        "only the lead and its three required fields"
    );
    for suffix in [
        "origin",
        "landing_page",
        "referrer",
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
    ] {
        let wanted = format!("carebus:conv-a3:{suffix}");
        assert!(
            requests.iter().all(|request| key(request) != wanted),
            "unexpected attribution write {wanted}"
        );
    }
}

/// @verify=CAPTURE-ATTRIBUTION.4
#[tokio::test]
async fn a_partial_attribution_failure_retries_under_the_same_keys() {
    let (base, server) = handover_server(Some(":utm_medium")).await;
    let client = conveyor(&base);
    let capture = attributed_capture();
    let error = capture::capture_lead(&client, &attributed_board(), &capture, "conv-a4")
        .await
        .expect_err("the utm_medium write fails once");
    assert!(error.starts_with("[retryable]"), "{error}");
    assert!(error.contains("handover-card-1"), "{error}");
    assert!(error.contains("retry the same conversation id"), "{error}");

    let answer = capture::capture_lead(&client, &attributed_board(), &capture, "conv-a4")
        .await
        .expect("the retry completes the capture");
    assert_eq!(answer["card_id"], json!("handover-card-1"));

    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    let mut grouped: HashMap<String, Vec<&Recorded>> = HashMap::new();
    for request in &requests {
        grouped.entry(key(request)).or_default().push(request);
    }
    assert_eq!(
        grouped.len(),
        12,
        "create, three required fields and eight attribution fields"
    );
    for (wanted, rows) in &grouped {
        let actions: Vec<String> = rows.iter().map(|request| action(request)).collect();
        assert!(
            actions.windows(2).all(|pair| pair[0] == pair[1]),
            "key {wanted} covers one action: {actions:?}"
        );
        let first = body_json(rows[0])["input"].clone();
        for row in &rows[1..] {
            assert_eq!(
                body_json(row)["input"],
                first,
                "key {wanted} replays the same input"
            );
        }
    }
    assert_eq!(
        grouped["carebus:conv-a4:utm_medium"].len(),
        2,
        "the failed attribution write and its replay share one key"
    );
}

// ── website attribution on the handover ──────────────────────────────────────────────────

fn attributed_handover_board() -> BoardConfig {
    BoardConfig {
        origin_field: Some("field-origin".to_owned()),
        landing_page_field: Some("field-landing".to_owned()),
        referrer_field: Some("field-referrer".to_owned()),
        utm_source_field: Some("field-utm-source".to_owned()),
        utm_medium_field: Some("field-utm-medium".to_owned()),
        utm_campaign_field: Some("field-utm-campaign".to_owned()),
        utm_term_field: Some("field-utm-term".to_owned()),
        utm_content_field: Some("field-utm-content".to_owned()),
        ..board()
    }
}

fn an_attributed_handover() -> Handover {
    Handover {
        conversation_id: "conv-ha1".to_owned(),
        handover_id: Some("h-a1".to_owned()),
        reason: None,
        name: Some("Ada".to_owned()),
        email: None,
        company_name: None,
        subject: None,
        summary: None,
        origin: Some("  website  ".to_owned()),
        landing_page: Some("/pricing".to_owned()),
        referrer: Some("https://search.example/".to_owned()),
        utm_source: Some("newsletter".to_owned()),
        utm_medium: Some("email".to_owned()),
        utm_campaign: Some("spring".to_owned()),
        utm_term: Some("crm".to_owned()),
        utm_content: Some("hero-cta".to_owned()),
    }
}

/// @verify=HANDOVER-ATTRIBUTION.1
#[tokio::test]
async fn a_recorded_handover_writes_configured_attribution_fields_with_distinct_keys() {
    let (base, server) = handover_server(None).await;
    capture::record_handover(
        &conveyor(&base),
        &attributed_handover_board(),
        &an_attributed_handover(),
    )
    .await
    .expect("the attributed handover");

    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    assert_eq!(
        requests.len(),
        10,
        "create, source and eight attribution fields"
    );
    for (suffix, field, value) in [
        ("origin", "field-origin", "website"),
        ("landing_page", "field-landing", "/pricing"),
        ("referrer", "field-referrer", "https://search.example/"),
        ("utm_source", "field-utm-source", "newsletter"),
        ("utm_medium", "field-utm-medium", "email"),
        ("utm_campaign", "field-utm-campaign", "spring"),
        ("utm_term", "field-utm-term", "crm"),
        ("utm_content", "field-utm-content", "hero-cta"),
    ] {
        let wanted = format!("carebus:conv-ha1:handover:h-a1:{suffix}");
        let request = by_key(&requests, &wanted);
        assert_eq!(action(request), "custom_fields.set_value");
        assert_eq!(
            body_json(request)["input"]["card_id"],
            json!("handover-card-1")
        );
        assert_eq!(body_json(request)["input"]["custom_field_id"], json!(field));
        assert_eq!(body_json(request)["input"]["content"], json!(value));
    }
}

/// @verify=HANDOVER-ATTRIBUTION.2
#[tokio::test]
async fn a_handover_skips_unconfigured_attribution_fields() {
    let (base, server) = handover_server(None).await;
    let board = BoardConfig {
        origin_field: Some("field-origin".to_owned()),
        utm_term_field: Some("field-utm-term".to_owned()),
        ..board()
    };
    capture::record_handover(&conveyor(&base), &board, &an_attributed_handover())
        .await
        .expect("the attributed handover");

    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    assert_eq!(
        requests.len(),
        4,
        "create, source and two configured fields"
    );
    let written: Vec<String> = requests
        .iter()
        .filter(|request| action(request) == "custom_fields.set_value")
        .map(|request| body_json(request)["input"]["custom_field_id"].to_string())
        .collect();
    assert!(written.contains(&json!("field-origin").to_string()));
    assert!(written.contains(&json!("field-utm-term").to_string()));
    for suffix in [
        "landing_page",
        "referrer",
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_content",
    ] {
        let wanted = format!("carebus:conv-ha1:handover:h-a1:{suffix}");
        assert!(
            requests.iter().all(|request| key(request) != wanted),
            "unexpected attribution write {wanted}"
        );
    }
}

/// @verify=HANDOVER-ATTRIBUTION.3
#[tokio::test]
async fn blank_handover_attribution_writes_nothing() {
    let (base, server) = handover_server(None).await;
    let mut handover = an_attributed_handover();
    handover.origin = Some("   ".to_owned());
    handover.landing_page = Some(String::new());
    handover.referrer = None;
    handover.utm_source = Some(" ".to_owned());
    handover.utm_medium = None;
    handover.utm_campaign = None;
    handover.utm_term = Some(String::new());
    handover.utm_content = None;
    capture::record_handover(&conveyor(&base), &attributed_handover_board(), &handover)
        .await
        .expect("the handover");

    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    assert_eq!(
        requests.len(),
        2,
        "create plus the source field only when attribution is blank"
    );
    assert!(
        requests
            .iter()
            .all(|request| !key(request).contains(":utm_")
                && !key(request).contains(":origin")
                && !key(request).contains(":landing_page")
                && !key(request).contains(":referrer"))
    );
}

/// @verify=HANDOVER-ATTRIBUTION.4
#[tokio::test]
async fn a_partial_handover_attribution_failure_retries_under_the_same_key() {
    let (base, server) = handover_server(Some(":utm_term")).await;
    let client = conveyor(&base);
    let handover = an_attributed_handover();
    let error = capture::record_handover(&client, &attributed_handover_board(), &handover)
        .await
        .expect_err("the utm_term write fails once");
    assert!(error.starts_with("[retryable]"), "{error}");
    assert!(error.contains("handover-card-1"), "{error}");
    assert!(
        error.contains("retry with the same conversation_id"),
        "{error}"
    );

    let answer = capture::record_handover(&client, &attributed_handover_board(), &handover)
        .await
        .expect("the retry completes the handover");
    assert_eq!(answer["card_id"], json!("handover-card-1"));

    let requests = server.requests.lock().expect("an unpoisoned stub").clone();
    let mut grouped: HashMap<String, Vec<&Recorded>> = HashMap::new();
    for request in &requests {
        grouped.entry(key(request)).or_default().push(request);
    }
    assert_eq!(
        grouped.len(),
        10,
        "one key per logical write across both attempts"
    );
    assert_eq!(
        grouped["carebus:conv-ha1:handover:h-a1:utm_term"].len(),
        2,
        "the failed attribution write and its replay share one key"
    );
}

#[test]
fn a_blank_attribution_route_field_is_refused() {
    let mut route = json!({
        "board_id": "b", "list_id": "l",
        "source_field": "s", "email_field": "e", "company_field": "c",
        "token_env": "TENANT_CAPTURE_TOKEN",
    });
    for field in [
        "origin_field",
        "landing_page_field",
        "referrer_field",
        "utm_source_field",
        "utm_medium_field",
        "utm_campaign_field",
        "utm_term_field",
        "utm_content_field",
    ] {
        route[field] = json!(" ");
        let config = json!({ ROUTED_TENANT: route.clone() }).to_string();
        let lookup = client_lookup(&config);
        let error =
            CaptureRoutes::from_lookup(&lookup).expect_err("a blank attribution field is refused");
        assert!(error.starts_with("[permanent]"), "{field}: {error}");
        assert!(error.contains(field), "{field}: {error}");
        assert!(
            route
                .as_object_mut()
                .expect("a route object")
                .remove(field)
                .is_some()
        );
    }
}
