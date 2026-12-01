//! Verifying `oauth-provider` access tokens from a resource server that isn't the authorization server: another
//! process, or another machine. It asks the authorization server's introspection endpoint (RFC 7662), authenticating
//! with a shared secret (`Config::with_introspection` on the server), and caches answers briefly.
//!
//! `Introspector` implements `oauth_provider::Verify`, so `oauth-provider-axum`'s `require_bearer` middleware works
//! with it exactly as with a `ResourceVerifier` in the same process.
//!
//! - A token is cached for `cache_for` (30 seconds by default), and never past its expiry, so a revoked token can
//!   work for up to that long. Set it to zero to ask every time.
//! - A token the server says is inactive is cached for the same time, so a client retrying a dead token doesn't
//!   reach the server on every request.
//! - If the server can't be reached, the request is refused with `Refusal::Unavailable` (a 503), never let through.
//!
//! ```no_run
//! use std::sync::Arc;
//! use oauth_provider::Verify;
//! use oauth_provider_verify::Introspector;
//!
//! # fn boot() -> Result<(), Box<dyn std::error::Error>> {
//! let verifier: Arc<dyn Verify> = Arc::new(Introspector::new(
//!     "https://auth.example.com/oauth/introspect",
//!     "the-shared-secret",
//!     "https://api.example.com/",
//! )?);
//! # Ok(()) }
//! ```

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use oauth_provider::token::digest;
use oauth_provider::{Refusal, Verified, Verify};
use serde_json::Value;

/// The most cached answers kept; past this, expired ones are dropped, then everything if needed.
const MAX_CACHED: usize = 10_000;

#[derive(Clone)]
enum Cached {
    Active(Verified),
    Inactive,
}

/// Verifies tokens by asking the authorization server's introspection endpoint.
pub struct Introspector {
    http: reqwest::Client,
    endpoint: String,
    secret: String,
    resource: String,
    scopes: Vec<String>,
    cache_for: chrono::Duration,
    cache: Mutex<HashMap<String, (Cached, DateTime<Utc>)>>,
}

impl std::fmt::Debug for Introspector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Introspector").field("endpoint", &self.endpoint).field("resource", &self.resource).finish()
    }
}

impl Introspector {
    /// A verifier for `resource` that asks `endpoint`, presenting `secret`.
    ///
    /// # Errors
    /// The HTTP client can't be built.
    pub fn new(endpoint: &str, secret: &str, resource: &str) -> Result<Self, reqwest::Error> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            http,
            endpoint: endpoint.to_string(),
            secret: secret.to_string(),
            resource: resource.to_string(),
            scopes: vec![],
            cache_for: chrono::Duration::seconds(30),
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// How long to trust an answer: 30 seconds by default.
    #[must_use]
    pub fn cache_for(mut self, d: Duration) -> Self {
        self.cache_for = chrono::Duration::from_std(d).unwrap_or_default();
        self
    }

    /// The scopes the resource asks for, named in its 401s' `WWW-Authenticate`.
    #[must_use]
    pub fn with_scopes(mut self, scopes: &[&str]) -> Self {
        self.scopes = scopes.iter().map(|s| (*s).to_string()).collect();
        self
    }

    fn cached(&self, key: &str, now: DateTime<Utc>) -> Option<Cached> {
        let cache = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let (answer, until) = cache.get(key)?;
        (now < *until).then(|| answer.clone())
    }

    fn remember(&self, key: String, answer: Cached, now: DateTime<Utc>) {
        let until = match &answer {
            Cached::Active(v) => (now + self.cache_for).min(v.expires_at),
            Cached::Inactive => now + self.cache_for,
        };
        if until <= now {
            return;
        }
        let mut cache = self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if cache.len() >= MAX_CACHED {
            cache.retain(|_, (_, u)| *u > now);
            if cache.len() >= MAX_CACHED {
                cache.clear();
            }
        }
        cache.insert(key, (answer, until));
    }

    async fn ask(&self, token: &str) -> Result<Cached, Refusal> {
        let unavailable = |why: String| {
            tracing::warn!(endpoint = %self.endpoint, error = %why, "token introspection failed");
            Refusal::Unavailable("The token couldn't be checked. Try again.".into())
        };
        let res = self
            .http
            .post(&self.endpoint)
            .bearer_auth(&self.secret)
            .form(&[("token", token)])
            .send()
            .await
            .map_err(|e| unavailable(e.to_string()))?;
        if !res.status().is_success() {
            return Err(unavailable(format!("HTTP {}", res.status().as_u16())));
        }
        let v: Value = res.json().await.map_err(|e| unavailable(e.to_string()))?;
        if v["active"].as_bool() != Some(true) {
            return Ok(Cached::Inactive);
        }
        let s = |k: &str| v[k].as_str().unwrap_or_default().to_string();
        let Some(expires_at) = v["exp"].as_i64().and_then(|e| DateTime::from_timestamp(e, 0)) else {
            return Err(unavailable("the introspection response has no exp".into()));
        };
        Ok(Cached::Active(Verified {
            subject: s("sub"),
            client_id: s("client_id"),
            scopes: s("scope").split(' ').filter(|x| !x.is_empty()).map(str::to_string).collect(),
            resource: s("aud"),
            expires_at,
            family_id: None,
        }))
    }
}

#[async_trait]
impl Verify for Introspector {
    async fn verify(&self, token: Option<&str>) -> Result<Verified, Refusal> {
        let Some(token) = token.filter(|t| !t.is_empty()) else { return Err(Refusal::Missing) };
        let now = Utc::now();
        let key = digest(token);
        let answer = match self.cached(&key, now) {
            Some(a) => a,
            None => {
                let a = self.ask(token).await?;
                self.remember(key, a.clone(), now);
                a
            }
        };
        match answer {
            Cached::Inactive => Err(Refusal::Invalid("The access token is unknown, expired or revoked.".into())),
            Cached::Active(v) if v.expires_at <= now => {
                Err(Refusal::Invalid("The access token is unknown, expired or revoked.".into()))
            }
            Cached::Active(v) if !oauth_provider::resource::same(&v.resource, &self.resource) => {
                Err(Refusal::Invalid("The access token was issued for another server.".into()))
            }
            Cached::Active(v) => Ok(v),
        }
    }

    fn challenge(&self, refusal: &Refusal) -> String {
        oauth_provider::challenge(&self.resource, &self.scopes, refusal)
    }
}
