//! The `/mcp` authentication middleware: the reference service's decision path, ported.
//!
//! Every request whose path is `/mcp` or starts with `/mcp/` passes through here before any
//! router or MCP handler runs — including paths no router knows, so a future route cannot be
//! accidentally anonymous.
//!
//! Three credential kinds exist on this surface:
//!
//! * **management** — `X-Tenant-Id: Bearer <licence>` plus `X-MCP-Admin-Key`; the licence's
//!   tenant must be in the operator allow-list and the key must equal a mounted key file.
//! * **binding** — `X-Tenant-Id: Bearer <tenant-level licence>` (or `Authorization: Bearer` as
//!   the documented off-cluster fallback) plus `X-MCP-Binding`.
//! * **builtin** — `X-Tenant-Id: Bearer <care-bus, agent or jeveration licence>` and NO
//!   `X-MCP-Binding`: the first-party tool surface, valid on `/mcp` alone
//!   ([`builtin_authority`]). A member's per-login licence authenticates too and gets an empty
//!   scope; an `agent` licence is limited to the website action tools and a `jeveration`
//!   licence to the jeveration namespace.
//!
//! Deliberately not ported (their observable failure is preserved as 401): Keycloak JWT callers
//! and the tool-builder, which is disabled in this deployment. The trusted-header extractor in
//! `crate::tenant` never authorises anything here: a bare `X-Tenant-Id` without the `Bearer`
//! licence prefix is just a malformed licence.

use std::sync::LazyLock;

use axum::extract::{FromRequestParts, Request, State};
use axum::http::HeaderMap;
use axum::http::HeaderValue;
use axum::http::header::CACHE_CONTROL;
use axum::http::request::Parts;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use regex::Regex;

use super::Auth;
use super::error::AuthError;
use super::principal::Principal;
use crate::builtin::scope::{AGENT_LICENCE_APP, CAREBUS_LICENCE_APP, JEVERATION_LICENCE_APP};

/// The request carries a resolved principal. Handlers take this extractor; the middleware
/// inserts the value before the inner service runs.
#[derive(Debug, Clone)]
pub struct AuthPrincipal(pub Principal);

impl<S> FromRequestParts<S> for AuthPrincipal
where
    S: Send + Sync,
{
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Principal>()
            .cloned()
            .map(AuthPrincipal)
            .ok_or(AuthError::Unauthorized)
    }
}

/// Paths a binding (non-management) caller may use; anything else under `/mcp` is management.
/// The `runs`/`sse`/`messages` prefixes match by prefix exactly like the reference service.
pub fn is_management(path: &str) -> bool {
    !(matches!(
        path,
        "/mcp" | "/mcp/" | "/mcp/sse" | "/mcp/messages" | "/mcp/available-tools"
    ) || path.starts_with("/mcp/runs")
        || path.starts_with("/mcp/sse/")
        || path.starts_with("/mcp/messages/"))
}

fn protected(path: &str) -> bool {
    if path != "/mcp" && !path.starts_with("/mcp/") {
        return false;
    }
    // The tenant builder and the internal provisioning surface carry their own credentials (a
    // tenant licence, a Keycloak service JWT, or both) and authenticate in their own
    // middleware; the reference's ASGI app exempts exactly these prefixes too.
    !(path == "/mcp/builder"
        || path.starts_with("/mcp/builder/")
        || path == "/mcp/internal"
        || path.starts_with("/mcp/internal/"))
}

/// The middleware body. Mount with
/// `axum::middleware::from_fn_with_state(auth, auth::protect)` after all routes are registered.
pub async fn protect(State(auth): State<Auth>, mut request: Request, next: Next) -> Response {
    let path = request.uri().path().to_owned();
    if !protected(&path) {
        return next.run(request).await;
    }
    // The header map is copied because `Body` is `Send` but not `Sync`: a `&Request` held
    // across an await would make this middleware's future non-`Send`, which axum requires.
    let headers = request.headers().clone();
    let principal = match authorize(&auth, &headers, &path).await {
        Ok(principal) => principal,
        Err(error) => return error.into_response(),
    };
    // Management JSON — and every run request — is read under the size bound before any
    // handler or schema validation sees it; the reference service does the same.
    let buffer = principal.management || path.starts_with("/mcp/runs");
    request.extensions_mut().insert(principal);
    if buffer {
        let (parts, body) = request.into_parts();
        match axum::body::to_bytes(body, auth.max_management_bytes).await {
            Ok(bytes) => request = Request::from_parts(parts, axum::body::Body::from(bytes)),
            Err(_) => return AuthError::TooLarge.into_response(),
        }
    }
    no_store(next.run(request).await)
}

async fn authorize(auth: &Auth, headers: &HeaderMap, path: &str) -> Result<Principal, AuthError> {
    // Exactly the reference's rule (`src/auth/protocol.py:382-384`): an operator key raises a
    // single run's path to management, but the collection POST `/mcp/runs` stays binding-auth,
    // so a management-shaped submission there is refused before admission, not at the handler.
    let management = is_management(path)
        || (path.starts_with("/mcp/runs/") && headers.contains_key("x-mcp-admin-key"));

    // The reference's non-binding branch (`protocol.py:391`): a licence caller that presents no
    // `X-MCP-Binding` is a BUILTIN caller, never a binding caller, and is resolved before the
    // binding path. Its absence is what makes the builtin provider reachable at all; without it
    // a tenant's care-bus licence was refused 401 and the 34 first-party tools served no caller.
    if !management && !headers.contains_key("x-mcp-binding") {
        return builtin_authority(auth, headers, path).await;
    }

    let mut gateway = header(headers, "x-tenant-id", 4103)?;
    if !management && !gateway.as_deref().is_some_and(|v| v.starts_with("Bearer ")) {
        // Through the ingress the edge strips the client's X-Tenant-Id, so an off-cluster
        // binding caller sends its tenant licence as Authorization: Bearer instead.
        gateway = header(headers, "authorization", 4103)?;
    }
    let token = gateway
        .as_deref()
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty())
        .ok_or(AuthError::Unauthorized)?;

    let admin_key = if management {
        header(headers, "x-mcp-admin-key", 4096)?
    } else {
        None
    };
    let binding_token = if management {
        None
    } else {
        header(headers, "x-mcp-binding", 4096)?
    };
    if (management && admin_key.is_none()) || (!management && binding_token.is_none()) {
        return Err(AuthError::Unauthorized);
    }

    let identity = auth.licences.authenticate(token).await?;
    let principal = if management {
        // Evaluated after the licence, like the reference service: an invalid licence is 401
        // even when the platform header is also malformed.
        let platform_key = header(headers, "x-mcp-platform-admin-key", 4096)?;
        let admin_key = admin_key.as_deref().ok_or(AuthError::Unauthorized)?;
        auth.management
            .authorize(&identity, admin_key, platform_key.as_deref())?
    } else {
        if !identity.tenant_level() {
            return Err(AuthError::Unauthorized);
        }
        let binding_token = binding_token.as_deref().ok_or(AuthError::Unauthorized)?;
        let binding = auth.bindings.authenticate(&identity, binding_token).await?;
        Principal {
            tenant_id: identity.tenant_id,
            license_id: identity.license_id,
            subject: identity.subject,
            binding_id: Some(binding.binding_id),
            binding_revision: Some(binding.revision),
            management: false,
            platform: false,
            licence: None,
        }
    };

    if let Some(key) = header(headers, "x-mcp-idempotency-key", 128)?
        && !IDEMPOTENCY_KEY.is_match(&key)
    {
        return Err(AuthError::Unauthorized);
    }
    Ok(principal)
}

/// A caller with a licence but no binding: the reference's `authenticate_caller`
/// (`protocol.py:93-140`), fail closed.
///
/// `X-Tenant-Id: Bearer <licence>` — `Authorization` is never a licence candidate here — and
/// only a `care-bus`, `agent` or `jeveration` licence authenticates this way. The credential is
/// valid on the protocol endpoint alone: every other path is 403, not "unknown route". An `mcp`
/// licence with no binding is 401 "binding required", which is also the reference's answer while
/// the tool builder is disabled.
///
/// The reference authenticates a *member* care-bus licence too and then gives it no scope
/// (`scope.py:95`, an empty listing; every call denied and audited). It can only tell that
/// apart from the tenant's own licence by the introspection's `subject_kind`, so the principal
/// carries the authority's `app` and `subject_kind`; the builtin caller derives its scope from
/// those facts, never from the `svc:` shape of the subject.
async fn builtin_authority(
    auth: &Auth,
    headers: &HeaderMap,
    path: &str,
) -> Result<Principal, AuthError> {
    let gateway = header(headers, "x-tenant-id", 4103)?.ok_or(AuthError::Unauthorized)?;
    let token = gateway
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty())
        .ok_or(AuthError::Unauthorized)?;
    let licence = auth.licences.introspect_any(token).await?;
    let builtin_app = licence.app == CAREBUS_LICENCE_APP
        || licence.app == AGENT_LICENCE_APP
        || licence.app == JEVERATION_LICENCE_APP;
    if !builtin_app {
        // The tool builder (`auth/protocol.py:113-125,163-181`): the tenant's OWN tenant-level
        // `mcp` licence with no binding, scoped to the builder_* toolkit only, and only while
        // the builder is enabled. With the flag off this licence is the reference's 401
        // "binding required"; a member licence and the platform tenant are refused.
        if !auth.builder_enabled || auth.license_app_key.as_deref() != Some(licence.app.as_str()) {
            return Err(AuthError::Unauthorized);
        }
        if !licence.identity.tenant_level() {
            return Err(AuthError::Unauthorized);
        }
        if licence.identity.tenant_id == auth.platform_tenant_id {
            return Err(AuthError::Forbidden);
        }
        // `PROTOCOL_PATHS = {"/mcp", "/mcp/"}`.
        if path != "/mcp" && path != "/mcp/" {
            return Err(AuthError::Forbidden);
        }
        return Ok(Principal {
            tenant_id: licence.identity.tenant_id,
            license_id: licence.identity.license_id,
            subject: licence.identity.subject,
            binding_id: None,
            binding_revision: None,
            management: false,
            platform: false,
            licence: Some(super::principal::LicenceFacts {
                app: licence.app,
                subject_kind: licence.identity.subject_kind,
            }),
        });
    }
    // `PROTOCOL_PATHS = {"/mcp", "/mcp/"}`.
    if path != "/mcp" && path != "/mcp/" {
        return Err(AuthError::Forbidden);
    }
    Ok(Principal {
        tenant_id: licence.identity.tenant_id,
        license_id: licence.identity.license_id,
        subject: licence.identity.subject,
        binding_id: None,
        binding_revision: None,
        management: false,
        platform: false,
        licence: Some(super::principal::LicenceFacts {
            app: licence.app,
            subject_kind: licence.identity.subject_kind,
        }),
    })
}

/// One header value, printable ASCII, bounded; a leading `Bearer ` prefix is allowed to carry
/// its single space. Duplicates are refused rather than merged.
fn header(
    headers: &HeaderMap,
    name: &'static str,
    maximum: usize,
) -> Result<Option<String>, AuthError> {
    let mut values = headers.get_all(name).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(AuthError::Unauthorized);
    }
    let bytes = value.as_bytes();
    let len = bytes.len();
    let printable = |byte: &u8| (33..=126).contains(byte);
    let valid = (1..=maximum).contains(&len) && bytes.iter().all(printable);
    if !valid {
        let bearer_value = matches!(name, "x-tenant-id" | "authorization")
            && bytes.starts_with(b"Bearer ")
            && len <= maximum
            && bytes[7..].iter().all(printable);
        if !bearer_value {
            return Err(AuthError::Unauthorized);
        }
    }
    String::from_utf8(bytes.to_vec())
        .map(Some)
        .map_err(|_| AuthError::Unauthorized)
}

static IDEMPOTENCY_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.:-]{1,128}$").expect("static pattern"));

fn no_store(mut response: Response) -> Response {
    response
        .headers_mut()
        .append(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authorize_future_is_send() {
        fn assert_send<T: Send>(_: T) {}
        let auth = Auth::from_config(&crate::config::AuthConfig::default()).unwrap();
        let headers = HeaderMap::new();
        assert_send(authorize(&auth, &headers, "/mcp/tools"));
    }

    #[test]
    fn management_partition_matches_the_reference_service() {
        for path in [
            "/mcp",
            "/mcp/",
            "/mcp/sse",
            "/mcp/messages",
            "/mcp/available-tools",
            "/mcp/runs",
            "/mcp/runs/abc",
            "/mcp/sse/abc",
            "/mcp/messages/abc",
            // A literal prefix, exactly like the reference service: `runsx` also matches.
            "/mcp/runsx",
        ] {
            assert!(!is_management(path), "{path}");
        }
        for path in [
            "/mcp/tools",
            "/mcp/toolkits",
            "/mcp/bindings",
            "/mcp/builder",
            "/mcp/internal/tenants",
            "/mcp/unknown",
        ] {
            assert!(is_management(path), "{path}");
        }
        // Only `/mcp` and `/mcp/...` are protected at all.
        assert!(protected("/mcp"));
        assert!(protected("/mcp/x"));
        assert!(!protected("/mcpx"));
        assert!(!protected("/health"));
    }
}
