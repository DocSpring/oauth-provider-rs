//! MCP additions for `oauth-provider`.
//!
//! - `known_clients`: the MCP clients you'll want to show as verified, by their client ID metadata document's URL
//!   (Claude, Claude Code, ChatGPT, Codex, Visual Studio Code). Each entry is checked against a copy of the real
//!   document in this crate's tests.
//! - `HttpDocuments`: fetches client ID metadata documents from the internet safely, for `Provider::with_documents`.
//! - `mcp_config`: a `Config` for an MCP server at `<issuer>/mcp`, with those clients.
//!
//! ```no_run
//! use oauth_provider::Provider;
//! use oauth_provider::memory::MemoryStorage;
//!
//! # fn boot() -> Result<(), Box<dyn std::error::Error>> {
//! let config = oauth_provider_mcp::mcp_config("https://mcp.example.com", "https://app.example.com/oauth/authorize")
//!     .with_service_name("Example");
//! let provider = Provider::new(config, MemoryStorage::new())?.with_documents(oauth_provider_mcp::HttpDocuments::new()?);
//! # Ok(()) }
//! ```

mod fetch;

pub use fetch::{FetchError, HttpDocuments, is_public};

use oauth_provider::{Config, KnownClient};

/// The MCP clients recognised by their client ID metadata document. Every name here is protected from lookalikes, so
/// an app with one of these names must be listed here, or its real client is warned about as a lookalike of itself.
#[must_use]
pub fn known_clients() -> Vec<KnownClient> {
    vec![
        KnownClient::new(
            "https://claude.ai/oauth/mcp-oauth-client-metadata",
            "Claude",
            &["https://claude.ai/api/mcp/auth_callback"],
            true,
        ),
        KnownClient::new(
            "https://claude.ai/oauth/claude-code-client-metadata",
            "Claude Code",
            &["http://localhost/callback", "http://127.0.0.1/callback"],
            false,
        ),
        KnownClient::new(
            "https://chatgpt.com/oauth/client.json",
            "ChatGPT",
            &["https://chatgpt.com/connector_platform_oauth_redirect"],
            true,
        ),
        // Codex's CLI, IDE extension and app use this document when the server advertises
        // `authorization_response_iss_parameter_supported` (oauth-provider does).
        KnownClient::new(
            "https://chatgpt.com/oauth/codex/client.json",
            "Codex",
            &["http://127.0.0.1/callback", "http://localhost/callback"],
            false,
        ),
        KnownClient::new(
            "https://vscode.dev/oauth/client-metadata.json",
            "Visual Studio Code",
            &["http://127.0.0.1:33418/", "https://vscode.dev/redirect"],
            false,
        ),
    ]
}

/// Companies people trust whose names an unverified app mustn't borrow, besides the known clients' own.
pub const PROTECTED_NAMES: [&str; 2] = ["OpenAI", "Anthropic"];

/// The resource identifier of an MCP server at `issuer`: `<issuer>/mcp`.
#[must_use]
pub fn resource(issuer: &str) -> String {
    format!("{}/mcp", issuer.trim_end_matches('/'))
}

/// A `Config` for an MCP server at `<issuer>/mcp`, with the scope `mcp`, the known MCP clients and the protected
/// company names. Set your product's name with `with_service_name`.
#[must_use]
pub fn mcp_config(issuer: &str, authorization_endpoint: &str) -> Config {
    Config::new(issuer, authorization_endpoint, &resource(issuer))
        .with_known_clients(known_clients())
        .with_protected_names(&PROTECTED_NAMES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use oauth_provider::clients::{parse_document, redirect_allowed};
    use oauth_provider::names::lookalike_of;

    #[test]
    fn known_clients_match_their_real_documents() {
        // The real documents, as fetched from each client_id on 20 Nov 2026.
        let docs = [
            include_str!("../tests/fixtures/clients/claude.json"),
            include_str!("../tests/fixtures/clients/claude-code.json"),
            include_str!("../tests/fixtures/clients/chatgpt.json"),
            include_str!("../tests/fixtures/clients/codex.json"),
            include_str!("../tests/fixtures/clients/vscode.json"),
        ];
        let known = known_clients();
        assert_eq!(docs.len(), known.len(), "every known client has a copy of its document");
        let config = mcp_config("https://mcp.example.com", "https://app.example.com/oauth/authorize");
        for (k, body) in known.iter().zip(docs) {
            let d =
                parse_document(&k.client_id, body.as_bytes()).unwrap_or_else(|e| panic!("{}: {}", k.client_id, e.0));
            assert_eq!(d.name, k.name, "{}", k.client_id);
            assert_eq!(d.redirect_uris, k.redirect_uris, "{}", k.client_id);
            assert_eq!(lookalike_of(&d.name, config.protected()), Some(k.name.as_str()), "{} is protected", k.name);
        }
        let codex = &known.iter().find(|k| k.name == "Codex").unwrap().redirect_uris;
        assert!(redirect_allowed(codex, "http://127.0.0.1:61234/callback"), "a native app picks its port");
        assert!(!redirect_allowed(codex, "http://127.0.0.1:61234/callback/abc"));
        assert!(config.known("https://chatgpt.com/oauth/codex/abc/client.json").is_none());
        assert!(config.known("https://chatgpt.com.example.dev/oauth/codex/client.json").is_none());
    }

    #[test]
    fn the_mcp_config_binds_tokens_to_the_mcp_path() {
        let c = mcp_config("https://mcp.example.com/", "https://app.example.com/oauth/authorize");
        assert_eq!(c.issuer, "https://mcp.example.com");
        assert_eq!(c.resources, vec!["https://mcp.example.com/mcp".to_string()]);
        assert_eq!(c.scopes, vec!["mcp".to_string()]);
    }
}
