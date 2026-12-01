//! An OAuth 2.1 authorization server core, built for MCP servers and any API that needs third-party apps to connect
//! on a person's behalf.
//!
//! It implements the [MCP authorization spec](https://modelcontextprotocol.io/specification/draft/basic/authorization):
//!
//! - the authorization code flow, with PKCE S256 only;
//! - client ID metadata documents and dynamic client registration (RFC 7591);
//! - `iss` in every authorization response (RFC 9207);
//! - tokens bound to their resource (RFC 8707);
//! - authorization server metadata (RFC 8414) and protected resource metadata (RFC 9728);
//! - refresh tokens that rotate on every use and revoke their whole connection when one is used twice;
//! - token revocation (RFC 7009) and introspection (RFC 7662);
//! - every code, token and client secret stored as a SHA-256, with prefixes secret scanners can match.
//!
//! What it leaves to your app: who the person is (your sign-in and sign-up), the consent page's markup, and where
//! things are stored (`Storage`). The crate decides what the consent page should say (`consent::Screen`); your app
//! renders it.
//!
//! The crates around this one:
//!
//! - `oauth-provider-axum`: the endpoints on axum routes, and a bearer-token middleware;
//! - `oauth-provider-postgres` and `oauth-provider-sqlite`: `Storage` implementations;
//! - `oauth-provider-storage-tests`: the conformance suite every `Storage` must pass;
//! - `oauth-provider-mcp`: the MCP clients you'll want to recognise, and a safe fetcher for metadata documents;
//! - `oauth-provider-verify`: verification for a resource server in another process, by introspection.
//!
//! ```
//! use oauth_provider::{Config, Provider, memory::MemoryStorage};
//!
//! let config = Config::new(
//!     "https://mcp.example.com",
//!     "https://app.example.com/oauth/authorize",
//!     "https://mcp.example.com/mcp",
//! )
//! .with_service_name("Example");
//! let provider = Provider::new(config, MemoryStorage::new()).expect("a valid config");
//! assert_eq!(provider.authorization_server_metadata()["issuer"], "https://mcp.example.com");
//! ```

pub mod clients;
pub mod config;
pub mod consent;
pub mod error;
pub mod memory;
pub mod names;
pub mod provider;
pub mod resource;
pub mod storage;
pub mod token;

pub use clients::{Client, KnownClient};
pub use config::{Config, ConfigError, IntrospectionClient, Lifetimes};
pub use error::OAuthError;
pub use provider::{
    AuthorizationRequest, AuthorizeError, Clock, Documents, Issued, NoDocuments, Provider, Refusal, ResourceVerifier,
    Verified, Verify, bearer, challenge, parse_params,
};
pub use storage::{Storage, StorageError};
pub use token::Prefixes;
