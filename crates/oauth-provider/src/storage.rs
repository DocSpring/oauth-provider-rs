//! Where clients, codes and tokens live. You implement `Storage` over your own database, or use
//! `oauth-provider-postgres` or `oauth-provider-sqlite`. Every implementation must pass the conformance suite in
//! `oauth-provider-storage-tests`.
//!
//! The server never stores a secret: codes, tokens and client secrets arrive here as SHA-256 digests
//! (`crate::token::digest`). Times come from the server's clock and are passed in, so storage never reads the time
//! itself and tests can move the clock.
//!
//! Two methods must be atomic, because they're how replayed secrets are caught:
//!
//! - `consume_code` marks a code used and reports whether it already was, in one step. Two requests racing with the
//!   same code must never both see "not used before".
//! - `rotate_refresh` does the same for a refresh token.

use async_trait::async_trait;
use chrono::{DateTime, Utc};

use crate::clients::Client;

/// A storage error, from whatever the database said.
#[derive(Debug, thiserror::Error)]
#[error("storage: {0}")]
pub struct StorageError(#[source] pub Box<dyn std::error::Error + Send + Sync>);

impl StorageError {
    /// Wraps any error.
    pub fn new(e: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self(Box::new(e))
    }

    /// An error from a message.
    pub fn msg(m: impl Into<String>) -> Self {
        Self(m.into().into())
    }
}

/// A storage result.
pub type Result<T> = std::result::Result<T, StorageError>;

/// An authorization code to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCode {
    /// The code's digest.
    pub code_hash: String,
    /// The app's OAuth `client_id`.
    pub client_id: String,
    /// Who approved it: the app's own user id, as a string.
    pub subject: String,
    /// The redirect URI the authorization request used.
    pub redirect_uri: String,
    /// The S256 PKCE challenge.
    pub code_challenge: String,
    /// The resource the tokens will be bound to (RFC 8707).
    pub resource: String,
    /// The scopes granted, space-separated.
    pub scope: String,
    /// When it was made.
    pub created_at: DateTime<Utc>,
    /// When it stops working.
    pub expires_at: DateTime<Utc>,
}

/// A stored authorization code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    /// The code's digest.
    pub code_hash: String,
    /// The app's OAuth `client_id`.
    pub client_id: String,
    /// The person: your app's user id, as a string.
    pub subject: String,
    /// The redirect URI the authorization request used.
    pub redirect_uri: String,
    /// The S256 PKCE challenge.
    pub code_challenge: String,
    /// The resource the token is bound to (RFC 8707).
    pub resource: String,
    /// The scopes granted, space-separated.
    pub scope: String,
    /// When it stops working.
    pub expires_at: DateTime<Utc>,
}

/// What `consume_code` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumed {
    /// The code as stored.
    pub code: Code,
    /// The code had been used before this call: a replay.
    pub was_used: bool,
}

/// A pair of tokens to store. A family is one connection: the tokens from one code and every refresh after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTokens {
    /// The connection these tokens belong to (a UUID).
    pub family_id: String,
    /// The code they were issued for, the first time; `None` on a refresh.
    pub code_hash: Option<String>,
    /// The app's OAuth `client_id`.
    pub client_id: String,
    /// The person: your app's user id, as a string.
    pub subject: String,
    /// The access token's digest.
    pub access_hash: String,
    /// The refresh token's digest.
    pub refresh_hash: String,
    /// The resource the token is bound to (RFC 8707).
    pub resource: String,
    /// The scopes granted, space-separated.
    pub scope: String,
    /// When it was made.
    pub created_at: DateTime<Utc>,
    /// When the access token stops working.
    pub access_expires_at: DateTime<Utc>,
    /// When the refresh token stops working.
    pub refresh_expires_at: DateTime<Utc>,
}

/// A stored pair of tokens, as `rotate_refresh` found it before changing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tokens {
    /// The connection it belongs to (a UUID).
    pub family_id: String,
    /// The app's OAuth `client_id`.
    pub client_id: String,
    /// The person: your app's user id, as a string.
    pub subject: String,
    /// The resource the token is bound to (RFC 8707).
    pub resource: String,
    /// The scopes granted, space-separated.
    pub scope: String,
    /// When the refresh token stops working.
    pub refresh_expires_at: DateTime<Utc>,
    /// When its refresh token was used.
    pub refreshed_at: Option<DateTime<Utc>>,
    /// When it was revoked.
    pub revoked_at: Option<DateTime<Utc>>,
}

/// A live access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    /// The connection it belongs to (a UUID).
    pub family_id: String,
    /// The app's OAuth `client_id`.
    pub client_id: String,
    /// The person: your app's user id, as a string.
    pub subject: String,
    /// The resource the token is bound to (RFC 8707).
    pub resource: String,
    /// The scopes granted, space-separated.
    pub scope: String,
    /// When it stops working.
    pub expires_at: DateTime<Utc>,
}

/// An app with a live connection to someone: a refresh token that still works.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    /// The app's OAuth `client_id`.
    pub client_id: String,
    /// The app's name.
    pub name: String,
    /// When the first live connection was made.
    pub connected_at: DateTime<Utc>,
    /// When one of its access tokens was last used.
    pub last_used_at: Option<DateTime<Utc>>,
}

/// What `sweep` deleted.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Swept {
    /// Codes deleted.
    pub codes: u64,
    /// Token pairs deleted.
    pub tokens: u64,
    /// Apps deleted.
    pub clients: u64,
}

/// Where clients, codes and tokens live.
#[async_trait]
pub trait Storage: Send + Sync + 'static {
    /// The app with this `client_id`.
    async fn client(&self, client_id: &str) -> Result<Option<Client>>;

    /// Stores a dynamically registered app. Its `client_id` is new.
    async fn insert_client(&self, client: &Client) -> Result<()>;

    /// Stores a metadata document's app, replacing what was stored for its `client_id` except `created_at` and
    /// `last_connected_at`. Returns the stored app.
    async fn upsert_client(&self, client: &Client) -> Result<Client>;

    /// Notes that someone approved a connection to the app.
    async fn client_connected(&self, client_id: &str, at: DateTime<Utc>) -> Result<()>;

    /// Stores an authorization code.
    async fn insert_code(&self, code: &NewCode) -> Result<()>;

    /// Marks the code used, atomically, and returns it with whether it had been used already. `None` for an unknown
    /// code.
    async fn consume_code(&self, code_hash: &str, at: DateTime<Utc>) -> Result<Option<Consumed>>;

    /// Stores a pair of tokens.
    async fn insert_tokens(&self, tokens: &NewTokens) -> Result<()>;

    /// Marks the refresh token used and its pair revoked, atomically, and returns the pair as it was before this call.
    /// `None` for an unknown refresh token. The caller checks `refreshed_at` to catch reuse.
    async fn rotate_refresh(&self, refresh_hash: &str, at: DateTime<Utc>) -> Result<Option<Tokens>>;

    /// Revokes every live token in a family. Returns how many pairs it revoked.
    async fn revoke_family(&self, family_id: &str, at: DateTime<Utc>) -> Result<u64>;

    /// Revokes every live token in the families issued for a code (a code used twice). Returns how many pairs.
    async fn revoke_code_families(&self, code_hash: &str, at: DateTime<Utc>) -> Result<u64>;

    /// The family of the token whose access or refresh digest is `token_hash`, if the token belongs to `client_id`
    /// (RFC 7009 revocation).
    async fn family_of(&self, token_hash: &str, client_id: &str) -> Result<Option<String>>;

    /// The live access token with this digest: not revoked, not expired at `at`. Notes that it was used, at most once
    /// a minute.
    async fn access(&self, access_hash: &str, at: DateTime<Utc>) -> Result<Option<Access>>;

    /// The apps with a live connection to `subject`, most recently connected first.
    async fn connections(&self, subject: &str, at: DateTime<Utc>) -> Result<Vec<Connection>>;

    /// Ends every connection of an app to `subject`: its tokens, and codes not yet exchanged. Returns how many token
    /// pairs it revoked.
    async fn disconnect(&self, subject: &str, client_id: &str, at: DateTime<Utc>) -> Result<u64>;

    /// Ends every connection of every app to `subject`. Returns how many token pairs it revoked.
    async fn disconnect_all(&self, subject: &str, at: DateTime<Utc>) -> Result<u64>;

    /// Deletes what's no use any more, as of `before`: codes that expired before it (and whose tokens are gone),
    /// token pairs whose refresh token expired before it, and dynamically registered apps created before it that
    /// nobody ever connected.
    async fn sweep(&self, before: DateTime<Utc>) -> Result<Swept>;
}
