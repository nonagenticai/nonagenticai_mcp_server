//! Shared size bound for JSON request bodies deserialized by route handlers.
//!
//! Every HTTP surface already bounds a raw request body before a handler sees it: the `/mcp`
//! authentication middleware buffers management and run requests up to
//! `MCP_MAX_MANAGEMENT_BYTES`, the builder middleware buffers with `to_bytes` at the same
//! bound, and the internal router installs `DefaultBodyLimit::max`. `AuthConfig::from_lookup`
//! caps `MCP_MAX_MANAGEMENT_BYTES` at [`MAX_JSON_BODY_BYTES`], so an explicit size guard at
//! each `serde_json::from_slice` site can never reject a body the HTTP layer admitted, while
//! making the input-size validation visible at the deserialization itself (CodeQL
//! `rust/unsafe-deserialization`).

/// The largest JSON request body any route deserializes: the upper bound
/// `MCP_MAX_MANAGEMENT_BYTES` accepts in `AuthConfig::from_lookup`.
pub const MAX_JSON_BODY_BYTES: usize = 1_048_576;

#[cfg(test)]
mod tests {
    use super::MAX_JSON_BODY_BYTES;
    use crate::config::AuthConfig;

    #[test]
    fn limit_covers_every_configured_management_body_bound() {
        assert_eq!(MAX_JSON_BODY_BYTES, 1_048_576);
        assert!(MAX_JSON_BODY_BYTES >= AuthConfig::default().max_management_bytes);
        let configured = AuthConfig::from_lookup(|key| {
            (key == "MCP_MAX_MANAGEMENT_BYTES").then(|| MAX_JSON_BODY_BYTES.to_string())
        })
        .expect("the ceiling is a valid MCP_MAX_MANAGEMENT_BYTES value");
        assert_eq!(configured.max_management_bytes, MAX_JSON_BODY_BYTES);
    }
}
