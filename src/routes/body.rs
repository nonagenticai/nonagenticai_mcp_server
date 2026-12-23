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

/// A syntactically valid JSON object (`{"x":"<padding>"}`) of exactly `len` bytes, for the
/// route modules' body-size guard tests.
///
/// Whitespace or malformed JSON is rejected by `serde_json` with the same error variant the
/// guard returns, so a guard test built from it passes even with the guard deleted. A valid
/// JSON object past the limit proves the guard itself runs: without it `serde_json` would
/// deserialize the body `Ok`.
#[cfg(test)]
pub(crate) fn valid_json_body_of_len(len: usize) -> Vec<u8> {
    const PREFIX: &[u8] = br#"{"x":""#;
    const SUFFIX: &[u8] = br#""}"#;
    assert!(
        len >= PREFIX.len() + SUFFIX.len(),
        "a JSON object needs at least {} bytes",
        PREFIX.len() + SUFFIX.len()
    );
    let mut body = Vec::with_capacity(len);
    body.extend_from_slice(PREFIX);
    body.resize(len - SUFFIX.len(), b'x');
    body.extend_from_slice(SUFFIX);
    body
}

#[cfg(test)]
mod tests {
    use super::MAX_JSON_BODY_BYTES;
    use super::valid_json_body_of_len;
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

    #[test]
    fn valid_json_body_of_len_builds_parseable_bodies_of_the_requested_length() {
        for len in [8usize, 64, MAX_JSON_BODY_BYTES] {
            let body = valid_json_body_of_len(len);
            assert_eq!(body.len(), len);
            let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert!(value["x"].is_string());
        }
    }
}
