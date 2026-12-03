//! Where clients, codes and tokens live. You implement `Storage` over your own database, or use
//! `oauth-provider-postgres` or `oauth-provider-sqlite`. Every implementation must pass the conformance suite in
//! `oauth-provider-storage-tests`.
//!
//! The server never stores a secret: codes, tokens and client secrets arrive here as SHA-256 digests
//! (`crate::token::digest`). Times come from the server's clock and are passed in, so storage never reads the time
//! itself and tests can move the clock.
//!
//! ## Families
//!
//! A family is one connection: the tokens from one authorization code and every refresh after it. A code carries its
//! family's id from the moment it's approved. Revoking a family (`revoke_family`) revokes every token in it **and
//! every token written into it later**, so a replay that races a legitimate exchange can't leave tokens alive.
//!
//! ## What must be atomic
//!
//! The provider checks a code or refresh token first (`code`, `refresh_tokens`, which change nothing), then makes the
//! change in one call that must be atomic:
//!
//! - `exchange_code` marks the code used and writes its tokens. A code used before instead revokes its family.
//! - `rotate` marks the refresh token used, revokes its pair and writes the successor. A refresh token used before
//!   instead revokes its family.
//! - Writing tokens into a family and revoking that family must be serialised (a lock on the family's row, or one
//!   writer at a time): either the revocation sees the new tokens, or the write sees the revocation and is refused.
//!
//! A failed check or a database error before the call leaves the code or refresh token as it was, so the client can
//! retry.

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
    /// The family its tokens will belong to (a new UUID).
    pub family_id: String,
    /// The app's OAuth `client_id`.
    pub client_id: String,
    /// Who approved it: your app's user id, as a string.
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
    /// The family its tokens belong to.
    pub family_id: String,
    /// The app's OAuth `client_id`.
    pub client_id: String,
    /// Who approved it.
    pub subject: String,
    /// The redirect URI the authorization request used.
    pub redirect_uri: String,
    /// The S256 PKCE challenge.
    pub code_challenge: String,
    /// The resource the tokens will be bound to.
    pub resource: String,
    /// The scopes granted, space-separated.
    pub scope: String,
    /// When it stops working.
    pub expires_at: DateTime<Utc>,
    /// Whether it has been used (or spent by a disconnect).
    pub used: bool,
}

/// A pair of tokens to store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewTokens {
    /// The connection these tokens belong to.
    pub family_id: String,
    /// The app's OAuth `client_id`.
    pub client_id: String,
    /// The person: your app's user id, as a string.
    pub subject: String,
    /// The access token's digest.
    pub access_hash: String,
    /// The refresh token's digest.
    pub refresh_hash: String,
    /// The resource the tokens are bound to (RFC 8707).
    pub resource: String,
    /// The scopes granted, space-separated.
    pub scope: String,
    /// When they were made.
    pub created_at: DateTime<Utc>,
    /// When the access token stops working.
    pub access_expires_at: DateTime<Utc>,
    /// When the refresh token stops working.
    pub refresh_expires_at: DateTime<Utc>,
}

/// A stored pair of tokens, found by its refresh token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tokens {
    /// The connection it belongs to.
    pub family_id: String,
    /// The app's OAuth `client_id`.
    pub client_id: String,
    /// The person.
    pub subject: String,
    /// The resource the tokens are bound to.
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
    /// The connection it belongs to.
    pub family_id: String,
    /// The app's OAuth `client_id`.
    pub client_id: String,
    /// The person.
    pub subject: String,
    /// The resource it's bound to.
    pub resource: String,
    /// The scopes granted, space-separated.
    pub scope: String,
    /// When it stops working.
    pub expires_at: DateTime<Utc>,
}

/// What `exchange_code` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exchange {
    /// The code was fresh: it's now used and the tokens are stored.
    Issued,
    /// The code had been used before (or its family was revoked): its family is revoked and nothing was stored.
    Replayed,
    /// No such code.
    Unknown,
}

/// What `rotate` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rotation {
    /// The refresh token was live: it's now used, its pair revoked and the successor stored.
    Rotated,
    /// The refresh token had been used before: its family is revoked and nothing was stored.
    Reused,
    /// The refresh token was revoked or expired (or its family was): nothing changed.
    Dead,
    /// No such refresh token.
    Unknown,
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

/// What `disconnect_resource` revoked. Each count is of what this call changed, so calling it again returns zeroes.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Revoked {
    /// Connections (families) revoked that weren't revoked before, including ones that only had a code not yet
    /// exchanged.
    pub families: u64,
    /// Token pairs revoked.
    pub tokens: u64,
    /// Codes spent before they were exchanged.
    pub codes: u64,
}

/// Where clients, codes and tokens live.
#[async_trait]
pub trait Storage: Send + Sync + 'static {
    /// The app with this `client_id`.
    async fn client(&self, client_id: &str) -> Result<Option<Client>>;

    /// Stores a dynamically registered app. Its `client_id` is new; inserting one that exists is an error.
    async fn insert_client(&self, client: &Client) -> Result<()>;

    /// Stores a metadata document's app, replacing what was stored for its `client_id` except `created_at` and
    /// `last_connected_at`. Returns the stored app.
    async fn upsert_client(&self, client: &Client) -> Result<Client>;

    /// Notes that someone approved a connection to the app.
    async fn client_connected(&self, client_id: &str, at: DateTime<Utc>) -> Result<()>;

    /// Stores an authorization code.
    async fn insert_code(&self, code: &NewCode) -> Result<()>;

    /// The code with this digest, unchanged.
    async fn code(&self, code_hash: &str) -> Result<Option<Code>>;

    /// Atomically: marks the code used and stores `tokens` (in the code's family). If the code had been used, or its
    /// family was revoked, revokes the family instead and stores nothing.
    async fn exchange_code(&self, code_hash: &str, at: DateTime<Utc>, tokens: &NewTokens) -> Result<Exchange>;

    /// The token pair with this refresh token digest, unchanged.
    async fn refresh_tokens(&self, refresh_hash: &str) -> Result<Option<Tokens>>;

    /// Atomically: if the refresh token is live (not used, not revoked, not expired at `at`, its family not revoked),
    /// marks it used, revokes its pair and stores `successor`. If it had been used, revokes its family instead.
    async fn rotate(&self, refresh_hash: &str, at: DateTime<Utc>, successor: &NewTokens) -> Result<Rotation>;

    /// Revokes a family: every live token in it now, and any written into it later. Returns how many token pairs it
    /// revoked now.
    async fn revoke_family(&self, family_id: &str, at: DateTime<Utc>) -> Result<u64>;

    /// The family of the token whose access or refresh digest is `token_hash`, if the token belongs to `client_id`
    /// (RFC 7009 revocation).
    async fn family_of(&self, token_hash: &str, client_id: &str) -> Result<Option<String>>;

    /// The live access token with this digest: not revoked, not expired at `at`. Notes that it was used, at most once
    /// a minute, and without writing on the other calls.
    async fn access(&self, access_hash: &str, at: DateTime<Utc>) -> Result<Option<Access>>;

    /// The apps with a live connection to `subject`, most recently connected first.
    async fn connections(&self, subject: &str, at: DateTime<Utc>) -> Result<Vec<Connection>>;

    /// Ends every connection of an app to `subject`: revokes their families (`revoke_family`) and spends codes not yet
    /// exchanged. Returns how many token pairs it revoked.
    async fn disconnect(&self, subject: &str, client_id: &str, at: DateTime<Utc>) -> Result<u64>;

    /// Ends every connection of every app to `subject`. Returns how many token pairs it revoked.
    async fn disconnect_all(&self, subject: &str, at: DateTime<Utc>) -> Result<u64>;

    /// Ends every connection `subject` has to one resource (RFC 8707), whatever the app: revokes the families of their
    /// tokens and codes bound to `resource` (`revoke_family`), and spends their codes for it not yet exchanged. Their
    /// connections to other resources, and other people's, stay. Atomic, like `disconnect`.
    ///
    /// The default returns an error, so storage written before 0.1.4 still compiles; every storage in this
    /// repository implements it, and 0.2 makes it required.
    async fn disconnect_resource(&self, subject: &str, resource: &str, at: DateTime<Utc>) -> Result<Revoked> {
        let _ = (subject, resource, at);
        Err(StorageError::msg("this storage doesn't implement disconnect_resource"))
    }

    /// Deletes what's no use any more, as of `before`: token pairs whose refresh token expired before it, codes that
    /// expired before it (and have no live tokens), and apps created before it that nobody ever connected (registered
    /// ones, and metadata documents' apps fetched for an authorization nobody approved).
    async fn sweep(&self, before: DateTime<Utc>) -> Result<Swept>;
}
