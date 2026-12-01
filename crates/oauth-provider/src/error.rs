//! Errors in OAuth's own shape (RFC 6749, section 5.2), which OAuth clients read.

use serde_json::{Value, json};

use crate::storage::StorageError;

/// An error for a JSON endpoint (registration, token, revocation, introspection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthError {
    /// The HTTP status: 400, 401 for `invalid_client`, 500 for a server error.
    pub status: u16,
    /// The OAuth error code, such as `invalid_grant`.
    pub error: &'static str,
    /// A sentence saying why.
    pub description: String,
    /// The `WWW-Authenticate` header to send with a 401, if any.
    pub challenge: Option<String>,
}

impl OAuthError {
    /// A 400 with this code.
    pub fn bad(error: &'static str, description: impl Into<String>) -> Self {
        Self { status: 400, error, description: description.into(), challenge: None }
    }

    /// `invalid_request`.
    pub fn invalid_request(description: impl Into<String>) -> Self {
        Self::bad("invalid_request", description)
    }

    /// `invalid_grant`.
    pub fn invalid_grant(description: impl Into<String>) -> Self {
        Self::bad("invalid_grant", description)
    }

    /// `invalid_client`, a 401 with `WWW-Authenticate: Basic` (the token and revocation endpoints).
    pub fn invalid_client(description: impl Into<String>) -> Self {
        Self {
            status: 401,
            error: "invalid_client",
            description: description.into(),
            challenge: Some("Basic realm=\"oauth\"".into()),
        }
    }

    /// A 401 for a missing or wrong bearer secret (the introspection endpoint).
    pub fn unauthorized_bearer(description: impl Into<String>) -> Self {
        Self {
            status: 401,
            error: "invalid_token",
            description: description.into(),
            challenge: Some("Bearer error=\"invalid_token\"".into()),
        }
    }

    /// `server_error`, a 500.
    pub fn server(e: &StorageError) -> Self {
        tracing::error!(error = %e, "oauth storage error");
        Self {
            status: 500,
            error: "server_error",
            description: "Something went wrong on the server. Try again.".into(),
            challenge: None,
        }
    }

    /// The JSON body.
    #[must_use]
    pub fn body(&self) -> Value {
        json!({"error": self.error, "error_description": self.description})
    }
}

impl From<StorageError> for OAuthError {
    fn from(e: StorageError) -> Self {
        Self::server(&e)
    }
}

impl std::fmt::Display for OAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.error, self.description)
    }
}

impl std::error::Error for OAuthError {}
