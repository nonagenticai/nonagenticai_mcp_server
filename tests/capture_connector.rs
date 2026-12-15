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

use mcp_server_rs::builtin::carebus::capture::{self, BoardConfig, Capture, CaptureRoutes};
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
        .err()
        .expect("no bearer, no capture");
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
    let error = CaptureRoutes::from_lookup(&malformed)
        .err()
        .expect("malformed JSON is refused");
    assert!(error.starts_with("[permanent]"), "{error}");

    let blank_token = client_lookup(
        &json!({
            ROUTED_TENANT: {
                "board_id": "b", "list_id": "l",
                "source_field": "s", "email_field": "e", "company_field": "c",
                "token_env": " ",
            }
        })
        .to_string(),
    );
    let error = CaptureRoutes::from_lookup(&blank_token)
        .err()
        .expect("a blank token variable is refused");
    assert!(error.contains("token_env"), "{error}");

    // A router built from a failed configuration refuses every caller, mapped or not.
    let refusing = CaptureRoutes::refusing(error);
    let error = refusing
        .resolve(Some(OTHER_TENANT), &malformed)
        .err()
        .expect("a refusing router writes nothing");
    assert!(error.starts_with("[permanent]"), "{error}");
}

fn client_lookup(routes: &str) -> impl Fn(&str) -> Option<String> + '_ {
    move |key: &str| match key {
        "CONVEYOR_CRM_TENANTS" => Some(routes.to_owned()),
        _ => None,
    }
}
