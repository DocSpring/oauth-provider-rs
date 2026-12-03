//! The authorization server's flows, free of any web framework: metadata, registration, the authorization request and
//! its decision, the token, revocation and introspection endpoints, and verifying a bearer token.
//! `oauth-provider-axum` puts these on routes; another framework's adapter only has to do the same.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use url::Url;

use crate::clients::{self, AUTH_METHODS, Client, DocumentError, Registration};
use crate::config::{Config, ConfigError};
use crate::consent::{self, Screen};
use crate::error::OAuthError;
use crate::resource;
use crate::storage::{Exchange, NewCode, NewTokens, Revoked, Rotation, Storage, StorageError};
use crate::token::{self, Kind};

/// The parameters of an authorization request that a consent form carries through, and that signing in carries back.
pub const AUTHORIZE_PARAMS: [&str; 8] = [
    "response_type",
    "client_id",
    "redirect_uri",
    "state",
    "code_challenge",
    "code_challenge_method",
    "resource",
    "scope",
];

/// A scope clients may send that every token has anyway: refresh tokens are always issued.
pub const OFFLINE_ACCESS: &str = "offline_access";

/// Where client metadata documents come from. `oauth-provider-mcp`'s `HttpDocuments` fetches them safely (no
/// redirects, a size cap, private addresses refused); tests use a map.
#[async_trait]
pub trait Documents: Send + Sync + 'static {
    /// The document's body, at most `clients::MAX_DOCUMENT_BYTES`.
    async fn get(&self, url: &str) -> Result<Vec<u8>, String>;
}

/// No documents: every client ID metadata document fails to load. The default until you set one.
pub struct NoDocuments;

#[async_trait]
impl Documents for NoDocuments {
    async fn get(&self, _url: &str) -> Result<Vec<u8>, String> {
        Err("fetching client metadata documents isn't set up".into())
    }
}

/// The most failed metadata document URLs remembered at once.
const MAX_FAILURES: usize = 10_000;

/// The time, for tests to move.
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// A query's or form body's parameters. One sent twice is an error (RFC 6749, section 3.1), and one sent empty
/// counts as not sent.
///
/// # Errors
/// A sentence naming the repeated parameter.
pub fn parse_params(raw: &str) -> Result<HashMap<String, String>, String> {
    let mut m = HashMap::new();
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        if v.is_empty() {
            continue;
        }
        let key: String = k.chars().take(40).collect();
        if m.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(format!("The parameter {key} was sent more than once."));
        }
    }
    Ok(m)
}

/// An authorization request that can't go back to the app: show this on an error page, never redirect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizeError {
    /// 400, or 500 for a storage error.
    pub status: u16,
    /// A sentence for the person.
    pub message: String,
}

impl AuthorizeError {
    fn bad(message: impl Into<String>) -> Self {
        Self { status: 400, message: message.into() }
    }
}

impl From<StorageError> for AuthorizeError {
    fn from(e: StorageError) -> Self {
        tracing::error!(error = %e, "oauth storage error");
        Self { status: 500, message: "Something went wrong on the server. Try connecting again.".into() }
    }
}

/// A checked authorization request: a known app, one of its redirect URIs, an S256 challenge and a resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationRequest {
    /// The app.
    pub client: Client,
    /// The redirect URI the authorization request used.
    pub redirect_uri: String,
    /// The `state` to send back, if the app sent one.
    pub state: Option<String>,
    /// The S256 PKCE challenge.
    pub code_challenge: String,
    /// The resource the token is bound to (RFC 8707).
    pub resource: String,
    /// The scopes asked for (the default when none were).
    pub scopes: Vec<String>,
    /// The request's parameters (those in `AUTHORIZE_PARAMS`), for the consent form's hidden fields. Includes
    /// `redirect_uri` even when the app left it out.
    pub params: Vec<(String, String)>,
    issuer: String,
}

impl AuthorizationRequest {
    /// The request as a path and query on the consent page's host (`authorization_endpoint`'s path), to come back to
    /// after signing in or signing up.
    #[must_use]
    pub fn return_to(&self, authorization_endpoint: &str) -> String {
        let path = Url::parse(authorization_endpoint)
            .map_or_else(|_| "/oauth/authorize".to_string(), |u| u.path().to_string());
        let mut s = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in &self.params {
            s.append_pair(k, v);
        }
        format!("{path}?{}", s.finish())
    }

    /// The redirect URI with `pairs`, `state` and `iss` (RFC 9207) in its query.
    fn back(&self, pairs: &[(&str, &str)]) -> String {
        let Ok(mut u) = Url::parse(&self.redirect_uri) else { return self.redirect_uri.clone() };
        {
            let mut q = u.query_pairs_mut();
            for (k, v) in pairs {
                q.append_pair(k, v);
            }
            if let Some(s) = &self.state {
                q.append_pair("state", s);
            }
            q.append_pair("iss", &self.issuer);
        }
        u.into()
    }

    /// The source a Content-Security-Policy `form-action` needs so the consent form can redirect to the app (Chrome
    /// checks a form's redirects): its origin, or for an app's own scheme, the scheme.
    ///
    /// Don't put a `form-action` directive on the consent page. Chrome checks every hop after the form posts, so a
    /// client whose callback redirects again (a loopback relay passing the code on to a hosted callback, as
    /// Executor's does) is blocked after approval: the page just sits there. `frame-ancestors 'none'` and the
    /// adapter's CSRF and Origin checks are what protect the form.
    #[deprecated(
        since = "0.1.3",
        note = "a form-action CSP breaks clients whose callback redirects again; leave form-action out"
    )]
    #[must_use]
    pub fn form_action_source(&self) -> Option<String> {
        let u = Url::parse(&self.redirect_uri).ok()?;
        let source = match u.scheme() {
            "http" | "https" => match u.port() {
                Some(port) => format!("{}://{}:{port}", u.scheme(), u.host_str()?),
                None => format!("{}://{}", u.scheme(), u.host_str()?),
            },
            scheme => format!("{scheme}:"),
        };
        source.bytes().all(|b| b.is_ascii_alphanumeric() || b"+-.:/[]".contains(&b)).then_some(source)
    }
}

/// What the token endpoint answers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Issued {
    /// The access token.
    pub access_token: String,
    /// The refresh token.
    pub refresh_token: String,
    /// Seconds until the access token expires.
    pub expires_in: i64,
    /// The scopes granted, space-separated.
    pub scope: String,
}

impl Issued {
    /// The JSON body (RFC 6749, section 5.1).
    #[must_use]
    pub fn body(&self) -> Value {
        json!({
            "access_token": self.access_token,
            "token_type": "Bearer",
            "expires_in": self.expires_in,
            "refresh_token": self.refresh_token,
            "scope": self.scope,
        })
    }
}

/// A live access token, verified for a resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The app's user id the token acts as.
    pub subject: String,
    /// The app it was issued to.
    pub client_id: String,
    /// The scopes.
    pub scopes: Vec<String>,
    /// The resource the token is bound to (RFC 8707).
    pub resource: String,
    /// When it stops working.
    pub expires_at: DateTime<Utc>,
    /// The connection it belongs to, for revoking it. `None` when verified by introspection, which doesn't say.
    pub family_id: Option<String>,
}

impl Verified {
    /// Whether the grant has every scope in `needed`; if not, the refusal for a 403 that names them.
    ///
    /// # Errors
    /// `Refusal::InsufficientScope` naming every scope needed.
    pub fn require(&self, needed: &[&str]) -> Result<(), Refusal> {
        if needed.iter().all(|n| self.scopes.iter().any(|s| s == n)) {
            Ok(())
        } else {
            Err(Refusal::InsufficientScope { scope: needed.join(" ") })
        }
    }
}

/// Why a bearer token was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Refusal {
    /// No `Authorization: Bearer` header.
    Missing,
    /// A token that isn't live (unknown, expired, revoked) or isn't for this resource.
    Invalid(String),
    /// The token couldn't be checked: storage or the introspection endpoint failed. A 503, not a 401, so clients
    /// retry instead of throwing their tokens away.
    Unavailable(String),
    /// A live token without the scopes this request needs: a 403, whose challenge names them so the client can ask
    /// the person for more (the MCP spec's step-up authorization).
    InsufficientScope {
        /// The scopes needed, space-separated.
        scope: String,
    },
}

/// Verifies bearer tokens for one resource: in the same process (`ResourceVerifier`) or over the network
/// (`oauth-provider-verify`'s `Introspector`). The axum middleware takes any `Verify`.
#[async_trait]
pub trait Verify: Send + Sync + 'static {
    /// The live token's grant, or why it was refused. `None` means the request had no bearer token.
    async fn verify(&self, token: Option<&str>) -> Result<Verified, Refusal>;

    /// The `WWW-Authenticate` value for a 401 with this refusal.
    fn challenge(&self, refusal: &Refusal) -> String;
}

/// Verifies tokens for `resource` against a `Provider` in this process.
pub struct ResourceVerifier<S: Storage> {
    provider: Arc<Provider<S>>,
    resource: String,
}

impl<S: Storage> ResourceVerifier<S> {
    /// A verifier for one of the provider's resources.
    pub fn new(provider: Arc<Provider<S>>, resource: &str) -> Self {
        Self { provider, resource: resource.to_string() }
    }
}

#[async_trait]
impl<S: Storage> Verify for ResourceVerifier<S> {
    async fn verify(&self, token: Option<&str>) -> Result<Verified, Refusal> {
        let Some(token) = token else { return Err(Refusal::Missing) };
        match self.provider.verify(token, &self.resource).await {
            Ok(found) => found,
            Err(e) => {
                tracing::error!(error = %e, "oauth storage error while verifying a token");
                Err(Refusal::Unavailable("The token couldn't be checked. Try again.".into()))
            }
        }
    }

    fn challenge(&self, refusal: &Refusal) -> String {
        self.provider.challenge(&self.resource, refusal)
    }
}

/// The `WWW-Authenticate` value for a 401 from `resource` (RFC 9728 section 5.1, RFC 6750 section 3): it points at the
/// resource's metadata, which is how an MCP client finds the authorization server.
#[must_use]
pub fn challenge(resource: &str, scopes: &[String], refusal: &Refusal) -> String {
    let metadata = resource::metadata_url(resource);
    let scope = scopes.join(" ");
    let clean = |s: &str| s.replace(['"', '\\'], "");
    match refusal {
        Refusal::InsufficientScope { scope: needed } => format!(
            "Bearer resource_metadata=\"{metadata}\", scope=\"{}\", error=\"insufficient_scope\"",
            clean(needed)
        ),
        Refusal::Missing | Refusal::Unavailable(_) => {
            format!("Bearer resource_metadata=\"{metadata}\", scope=\"{scope}\"")
        }
        Refusal::Invalid(why) => format!(
            "Bearer resource_metadata=\"{metadata}\", scope=\"{scope}\", error=\"invalid_token\", \
             error_description=\"{}\"",
            clean(why)
        ),
    }
}

/// The bearer token in an `Authorization` header's value: `None` for no header, `Some("")` for another scheme or no
/// token.
#[must_use]
pub fn bearer(authorization: Option<&str>) -> Option<&str> {
    let s = authorization?;
    match s.split_once(' ') {
        Some((scheme, token)) if scheme.eq_ignore_ascii_case("bearer") => Some(token.trim()),
        _ => Some(""),
    }
}

/// The OAuth authorization server.
pub struct Provider<S: Storage> {
    config: Config,
    storage: S,
    documents: Arc<dyn Documents>,
    clock: Clock,
    /// Metadata documents that couldn't be fetched, and when: not fetched again for `document_retry`, since anyone can
    /// start an authorization with any URL.
    failures: Mutex<HashMap<String, DateTime<Utc>>>,
}

impl<S: Storage> Provider<S> {
    /// A server with this setup and storage, which fetches no metadata documents until `with_documents`.
    ///
    /// # Errors
    /// A mistake in the setup (`Config::validate`).
    pub fn new(config: Config, storage: S) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(Self {
            config,
            storage,
            documents: Arc::new(NoDocuments),
            clock: Arc::new(Utc::now),
            failures: Mutex::new(HashMap::new()),
        })
    }

    /// Fetches client metadata documents through `documents`.
    #[must_use]
    pub fn with_documents(mut self, documents: impl Documents) -> Self {
        self.documents = Arc::new(documents);
        self
    }

    /// Reads the time from `clock` (for tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// The setup.
    pub const fn config(&self) -> &Config {
        &self.config
    }

    /// The storage.
    pub const fn storage(&self) -> &S {
        &self.storage
    }

    /// The time now, by the server's clock.
    pub fn now(&self) -> DateTime<Utc> {
        (self.clock)()
    }

    // Metadata.

    /// The authorization server metadata (RFC 8414), for `/.well-known/oauth-authorization-server`.
    pub fn authorization_server_metadata(&self) -> Value {
        let c = &self.config;
        let mut scopes = c.scopes.clone();
        scopes.push(OFFLINE_ACCESS.into());
        let mut m = json!({
            "issuer": c.issuer,
            "authorization_endpoint": c.authorization_endpoint,
            "token_endpoint": c.token_endpoint,
            "revocation_endpoint": c.revocation_endpoint,
            "scopes_supported": scopes,
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_methods_supported": AUTH_METHODS,
            "revocation_endpoint_auth_methods_supported": AUTH_METHODS,
            "code_challenge_methods_supported": ["S256"],
            "client_id_metadata_document_supported": c.metadata_documents,
            "authorization_response_iss_parameter_supported": true,
        });
        if let Some(r) = &c.registration_endpoint {
            m["registration_endpoint"] = json!(r);
        }
        if let Some(i) = &c.introspection_endpoint {
            m["introspection_endpoint"] = json!(i);
        }
        if let Some(d) = &c.service_documentation {
            m["service_documentation"] = json!(d);
        }
        m
    }

    /// The protected resource metadata (RFC 9728) for one of the configured resources, naming this server.
    pub fn protected_resource_metadata(&self, resource: &str) -> Value {
        let c = &self.config;
        let mut m = json!({
            "resource": resource,
            "authorization_servers": [c.issuer],
            "scopes_supported": c.scopes_for(resource),
            "bearer_methods_supported": ["header"],
            "resource_name": c.service_name,
        });
        if let Some(d) = &c.service_documentation {
            m["resource_documentation"] = json!(d);
        }
        m
    }

    /// The `WWW-Authenticate` header for a 401 from one of this server's resources (`challenge`).
    pub fn challenge(&self, resource: &str, refusal: &Refusal) -> String {
        challenge(resource, &self.config.scopes, refusal)
    }

    // Registration.

    /// Dynamic client registration (RFC 7591): the 201's body.
    ///
    /// # Errors
    /// `invalid_client_metadata` or `invalid_redirect_uri`, or a 404-like refusal when registration is off.
    pub async fn register(&self, body: &[u8]) -> Result<Value, OAuthError> {
        if self.config.registration_endpoint.is_none() {
            return Err(OAuthError::bad("invalid_request", "Dynamic client registration isn't offered."));
        }
        let Ok(value) = serde_json::from_slice::<Value>(body) else {
            return Err(OAuthError::bad("invalid_client_metadata", "The request body must be a JSON object."));
        };
        let r = clients::check_registration(&value).map_err(|e| OAuthError::bad(e.error, e.description))?;
        let secret = (r.auth_method != "none").then(|| self.config.prefixes.new_client_secret());
        let now = self.now();
        let client = Client {
            client_id: token::random_lower(24),
            registration: Registration::Dynamic,
            name: r.name.clone(),
            client_uri: r.client_uri.clone(),
            redirect_uris: r.redirect_uris.clone(),
            secret_hash: secret.as_deref().map(token::digest),
            metadata_fetched_at: None,
            created_at: now,
            last_connected_at: None,
        };
        self.storage.insert_client(&client).await?;
        let mut out = json!({
            "client_id": client.client_id,
            "client_id_issued_at": now.timestamp(),
            "client_name": r.name,
            "redirect_uris": r.redirect_uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": r.auth_method,
        });
        if let Some(u) = &r.client_uri {
            out["client_uri"] = json!(u);
        }
        if let Some(secret) = secret {
            out["client_secret"] = json!(secret);
            out["client_secret_expires_at"] = json!(0);
        }
        Ok(out)
    }

    // Clients by metadata document.

    fn failed_recently(&self, url: &str, now: DateTime<Utc>) -> bool {
        let map = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(url).is_some_and(|at| now - *at < self.config.lifetimes.document_retry)
    }

    fn remember_failure(&self, url: &str, now: DateTime<Utc>) {
        let mut map = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        if map.len() >= MAX_FAILURES {
            let retry = self.config.lifetimes.document_retry;
            map.retain(|_, at| now - *at < retry);
            if map.len() >= MAX_FAILURES {
                // Flooded within the retry window: forget them all rather than grow without bound.
                map.clear();
            }
        }
        map.insert(url.to_string(), now);
    }

    /// Whether connecting this client would fetch its metadata document now. An app can count this against a rate
    /// limit before calling `authorization`, since anyone can start an authorization with any URL.
    ///
    /// # Errors
    /// A storage error.
    pub async fn fetch_needed(&self, client_id: &str) -> Result<bool, StorageError> {
        if !self.config.metadata_documents || !clients::is_document_url(client_id) {
            return Ok(false);
        }
        let now = self.now();
        if self.failed_recently(client_id, now) {
            return Ok(false);
        }
        let stored = self.storage.client(client_id).await?;
        Ok(!stored
            .and_then(|c| c.metadata_fetched_at)
            .is_some_and(|at| now - at < self.config.lifetimes.document_refresh))
    }

    /// The app a metadata document's URL names: as fetched within `document_refresh`, or fetched now. A known app
    /// whose document can't be fetched uses its configured copy; another app keeps its last copy, if there is one.
    async fn client_from_document(&self, client_id: &str) -> Result<Result<Client, DocumentError>, StorageError> {
        let existing = self.storage.client(client_id).await?;
        if !self.fetch_needed(client_id).await?
            && let Some(c) = existing
        {
            return Ok(Ok(c));
        }
        let now = self.now();
        let name = &self.config.service_name;
        let fetched = if self.failed_recently(client_id, now) {
            Err(DocumentError(format!(
                "{name} couldn't load the app's client metadata from {client_id} a few minutes ago."
            )))
        } else {
            match self.documents.get(client_id).await {
                Ok(body) => clients::parse_document(client_id, &body),
                Err(e) => {
                    tracing::info!(error = %e, client_id, "couldn't fetch an OAuth client's metadata document");
                    Err(DocumentError(format!("{name} couldn't load the app's client metadata from {client_id}.")))
                }
            }
        };
        let (doc, fetched_at) = match fetched {
            Ok(d) => (d, Some(now)),
            Err(e) => {
                self.remember_failure(client_id, now);
                if let Some(k) = self.config.known(client_id) {
                    let doc = clients::Document {
                        name: k.name.clone(),
                        client_uri: None,
                        redirect_uris: k.redirect_uris.clone(),
                    };
                    (doc, existing.as_ref().and_then(|c| c.metadata_fetched_at))
                } else if let Some(c) = existing {
                    return Ok(Ok(c));
                } else {
                    return Ok(Err(e));
                }
            }
        };
        let client = Client {
            client_id: client_id.to_string(),
            registration: Registration::MetadataDocument,
            name: doc.name,
            client_uri: doc.client_uri,
            redirect_uris: doc.redirect_uris,
            secret_hash: None,
            metadata_fetched_at: fetched_at,
            created_at: now,
            last_connected_at: None,
        };
        Ok(Ok(self.storage.upsert_client(&client).await?))
    }

    // The authorization endpoint.

    /// Checks an authorization request's parameters (`parse_params`). Anything wrong is an error page, never a
    /// redirect: nobody has seen the consent page yet, so a link someone was sent must never bounce them on to a page
    /// of the link's choosing. Only the person's own cancel goes back to the app with an error (`deny`).
    ///
    /// # Errors
    /// What to say on the error page.
    pub async fn authorization(&self, p: &HashMap<String, String>) -> Result<AuthorizationRequest, AuthorizeError> {
        let name = &self.config.service_name;
        let Some(client_id) = p.get("client_id") else {
            return Err(AuthorizeError::bad("The app's request has no client_id. Try connecting from the app again."));
        };
        let client = if self.config.metadata_documents && clients::is_document_url(client_id) {
            match self.client_from_document(client_id).await? {
                Ok(c) => c,
                Err(e) => return Err(AuthorizeError::bad(e.0)),
            }
        } else {
            match self.storage.client(client_id).await? {
                Some(c) => c,
                None => {
                    return Err(AuthorizeError::bad(format!(
                        "{name} doesn't know this app (its client_id). Remove {name} from the app, add it again and \
                         connect."
                    )));
                }
            }
        };
        let redirect_uri = match p.get("redirect_uri") {
            Some(given) if clients::redirect_allowed(&client.redirect_uris, given) => given.clone(),
            Some(_) => {
                return Err(AuthorizeError::bad(format!(
                    "The app asked {name} to send you somewhere it didn't register (its redirect_uri), so {name} won't."
                )));
            }
            None if client.redirect_uris.len() == 1 => client.redirect_uris[0].clone(),
            None => return Err(AuthorizeError::bad("The app's request has no redirect_uri.")),
        };
        let try_again = "Try connecting from the app again, or tell its makers.";
        if p.get("response_type").map(String::as_str) != Some("code") {
            return Err(AuthorizeError::bad(format!(
                "The app asked for a kind of sign-in {name} doesn't offer (response_type must be code). {try_again}"
            )));
        }
        if p.get("code_challenge_method").map(String::as_str) != Some("S256") {
            return Err(AuthorizeError::bad(format!(
                "The app's request has no PKCE challenge (code_challenge_method must be S256). {try_again}"
            )));
        }
        let Some(code_challenge) = p.get("code_challenge").filter(|c| token::challenge_ok(c)).cloned() else {
            return Err(AuthorizeError::bad(format!(
                "The app's code_challenge isn't an S256 challenge (43 base64url characters). {try_again}"
            )));
        };
        let resource = match p.get("resource") {
            Some(r) => match resource::find(r, &self.config.resources) {
                Some(found) => found.to_string(),
                None => {
                    return Err(AuthorizeError::bad(format!(
                        "The app asked to connect to another server (its resource must be {}). {try_again}",
                        self.config.resources.join(" or ")
                    )));
                }
            },
            None => self.config.resources[0].clone(),
        };
        let mut scopes: Vec<String> = vec![];
        for s in p.get("scope").map(String::as_str).unwrap_or_default().split(' ').filter(|s| !s.is_empty()) {
            if s == OFFLINE_ACCESS || scopes.iter().any(|x| x == s) {
                continue;
            }
            if !self.config.scopes.iter().any(|x| x == s) {
                let shown: String = s.chars().take(60).collect();
                return Err(AuthorizeError::bad(format!(
                    "The app asked for a scope {name} doesn't offer ({shown}). {try_again}"
                )));
            }
            scopes.push(s.to_string());
        }
        if scopes.is_empty() {
            scopes.push(self.config.scopes[0].clone());
        }
        let mut params: Vec<(String, String)> =
            AUTHORIZE_PARAMS.iter().filter_map(|k| p.get(*k).map(|v| ((*k).to_string(), v.clone()))).collect();
        if !p.contains_key("redirect_uri") {
            params.push(("redirect_uri".into(), redirect_uri.clone()));
        }
        Ok(AuthorizationRequest {
            client,
            redirect_uri,
            state: p.get("state").cloned(),
            code_challenge,
            resource,
            scopes,
            params,
            issuer: self.config.issuer.clone(),
        })
    }

    /// What the consent page should say about the request's app.
    pub fn consent(&self, req: &AuthorizationRequest) -> Screen {
        consent::screen(&self.config, &req.client, &req.redirect_uri)
    }

    /// The person approved: issues a code for `subject` with `scopes` (the requested ones, or fewer: your app decides,
    /// and may add its own, such as `org:acme`), and returns where to send the browser: the app's redirect URI with
    /// the code, `state` and `iss`.
    ///
    /// # Errors
    /// A storage error.
    pub async fn approve(
        &self,
        req: &AuthorizationRequest,
        subject: &str,
        scopes: &[String],
    ) -> Result<String, StorageError> {
        let now = self.now();
        self.storage.client_connected(&req.client.client_id, now).await?;
        let code = token::new_code();
        self.storage
            .insert_code(&NewCode {
                code_hash: token::digest(&code),
                family_id: uuid::Uuid::new_v4().to_string(),
                client_id: req.client.client_id.clone(),
                subject: subject.to_string(),
                redirect_uri: req.redirect_uri.clone(),
                code_challenge: req.code_challenge.clone(),
                resource: req.resource.clone(),
                scope: scopes.join(" "),
                created_at: now,
                expires_at: now + self.config.lifetimes.code,
            })
            .await?;
        Ok(req.back(&[("code", &code)]))
    }

    /// The person cancelled: where to send the browser (the app, with `access_denied`).
    pub fn deny(&self, req: &AuthorizationRequest) -> String {
        req.back(&[("error", "access_denied"), ("error_description", "The person cancelled connecting this app.")])
    }

    // The token, revocation and introspection endpoints.

    /// Reads a token or revocation request: a form body, and the client it authenticates as (HTTP Basic,
    /// `client_secret` in the body, or a public client's `client_id` alone; RFC 6749, section 2.3.1).
    async fn client_request(
        &self,
        body: &[u8],
        content_type: Option<&str>,
        authorization: Option<&str>,
    ) -> Result<(Client, HashMap<String, String>), OAuthError> {
        let form = content_type
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"));
        if !form {
            return Err(OAuthError::invalid_request(
                "Send the request as a form, with Content-Type: application/x-www-form-urlencoded.",
            ));
        }
        let p = std::str::from_utf8(body)
            .map_err(|_| "The request body isn't UTF-8.".to_string())
            .and_then(parse_params)
            .map_err(OAuthError::invalid_request)?;
        let basic = authorization
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
            .map(|(_, b)| b.trim());
        let (id, secret) = match basic {
            Some(b) => {
                let decoded =
                    base64::engine::general_purpose::STANDARD.decode(b).ok().and_then(|d| String::from_utf8(d).ok());
                let Some((id, secret)) = decoded.as_deref().and_then(|d| d.split_once(':')) else {
                    return Err(OAuthError::invalid_client("The Authorization header isn't valid HTTP Basic."));
                };
                // RFC 6749, section 2.3.1: the id and secret are form-encoded before Basic.
                let unescape = |s: &str| {
                    url::form_urlencoded::parse(format!("x={s}").as_bytes())
                        .next()
                        .map(|(_, v)| v.into_owned())
                        .unwrap_or_default()
                };
                let (id, secret) = (unescape(id), unescape(secret));
                if p.get("client_id").is_some_and(|c| *c != id) {
                    return Err(OAuthError::invalid_request("client_id doesn't match the Authorization header."));
                }
                if p.contains_key("client_secret") {
                    return Err(OAuthError::invalid_request(
                        "Send the client secret in the Authorization header or the body, not both.",
                    ));
                }
                (id, Some(secret))
            }
            None => match p.get("client_id") {
                Some(id) => (id.clone(), p.get("client_secret").cloned()),
                None => return Err(OAuthError::invalid_client("The request has no client_id.")),
            },
        };
        let Some(client) = self.storage.client(&id).await? else {
            return Err(OAuthError::invalid_client("This client_id isn't known. Connect again."));
        };
        if client.confidential() && !secret.as_deref().is_some_and(|s| client.secret_matches(s)) {
            return Err(OAuthError::invalid_client("The client secret is missing or wrong."));
        }
        Ok((client, p))
    }

    /// The token endpoint: the `authorization_code` and `refresh_token` grants.
    ///
    /// # Errors
    /// The grant's refusal, in OAuth's shape.
    pub async fn token(
        &self,
        body: &[u8],
        content_type: Option<&str>,
        authorization: Option<&str>,
    ) -> Result<Issued, OAuthError> {
        let (client, p) = self.client_request(body, content_type, authorization).await?;
        let get = |k: &str| p.get(k).map(String::as_str);
        match get("grant_type") {
            Some("authorization_code") => {
                let (Some(code), Some(verifier)) = (get("code"), get("code_verifier")) else {
                    return Err(OAuthError::invalid_request("code and code_verifier are required."));
                };
                self.redeem_code(&client, code, verifier, get("redirect_uri"), get("resource")).await
            }
            Some("refresh_token") => {
                let Some(refresh) = get("refresh_token") else {
                    return Err(OAuthError::invalid_request("refresh_token is required."));
                };
                self.refresh(&client, refresh, get("resource")).await
            }
            Some(_) => Err(OAuthError::bad(
                "unsupported_grant_type",
                "Only the authorization_code and refresh_token grants are supported.",
            )),
            None => Err(OAuthError::invalid_request("grant_type is required.")),
        }
    }

    /// A new pair of tokens for a family, and the token endpoint's answer for it.
    fn new_tokens(
        &self,
        family_id: &str,
        client_id: &str,
        subject: &str,
        resource: &str,
        scope: &str,
    ) -> (NewTokens, Issued) {
        let now = self.now();
        let l = &self.config.lifetimes;
        let access_token = self.config.prefixes.new_access();
        let refresh_token = self.config.prefixes.new_refresh();
        let stored = NewTokens {
            family_id: family_id.to_string(),
            client_id: client_id.to_string(),
            subject: subject.to_string(),
            access_hash: token::digest(&access_token),
            refresh_hash: token::digest(&refresh_token),
            resource: resource.to_string(),
            scope: scope.to_string(),
            created_at: now,
            access_expires_at: now + l.access,
            refresh_expires_at: now + l.refresh,
        };
        (stored, Issued { access_token, refresh_token, expires_in: l.access.num_seconds(), scope: scope.to_string() })
    }

    /// The `authorization_code` grant. Every check runs before anything changes, so a failed exchange leaves the code
    /// for the app to retry; then `exchange_code` spends the code and stores its tokens in one step.
    async fn redeem_code(
        &self,
        client: &Client,
        code: &str,
        verifier: &str,
        redirect_uri: Option<&str>,
        resource: Option<&str>,
    ) -> Result<Issued, OAuthError> {
        let now = self.now();
        let unknown = || OAuthError::invalid_grant("The authorization code is unknown or expired.");
        let replayed = || {
            OAuthError::invalid_grant(
                "The authorization code was already used, so the tokens issued for it are revoked. Connect again.",
            )
        };
        let code_hash = token::digest(code);
        let Some(c) = self.storage.code(&code_hash).await? else { return Err(unknown()) };
        if c.client_id != client.client_id {
            return Err(unknown());
        }
        let (tokens, issued) = self.new_tokens(&c.family_id, &client.client_id, &c.subject, &c.resource, &c.scope);
        if c.used {
            // A code used twice: whoever has it now may not be the app, so the tokens it got are revoked (OAuth 2.1,
            // section 4.1.3). `exchange_code` does that for a used code.
            self.storage.exchange_code(&code_hash, now, &tokens).await?;
            return Err(replayed());
        }
        if c.expires_at < now {
            return Err(unknown());
        }
        // RFC 6749, section 4.1.3: required when the authorization request had one. Every request here has one (it's
        // filled in for an app with a single redirect URI), so it's required unless the app has only one.
        match redirect_uri {
            Some(r) if r != c.redirect_uri => {
                return Err(OAuthError::invalid_grant("redirect_uri isn't the one the authorization request used."));
            }
            None if client.redirect_uris.len() != 1 => {
                return Err(OAuthError::invalid_request("redirect_uri is required."));
            }
            _ => {}
        }
        if resource.is_some_and(|r| !resource::same(r, &c.resource)) {
            return Err(OAuthError::bad("invalid_target", "resource isn't the one the authorization request was for."));
        }
        if !token::verifier_ok(verifier) {
            return Err(OAuthError::invalid_request(
                "code_verifier must be 43 to 128 letters, digits, '-', '.', '_' or '~' (RFC 7636).",
            ));
        }
        if !token::pkce_matches(verifier, &c.code_challenge) {
            return Err(OAuthError::invalid_grant("code_verifier doesn't match the code_challenge."));
        }
        match self.storage.exchange_code(&code_hash, now, &tokens).await? {
            Exchange::Issued => Ok(issued),
            Exchange::Replayed => Err(replayed()),
            Exchange::Unknown => Err(unknown()),
        }
    }

    /// The `refresh_token` grant. The client and resource are checked before anything changes, so a refresh token
    /// sent by the wrong client, or with the wrong resource, stays live; then `rotate` spends it and stores its
    /// successor in one step.
    async fn refresh(
        &self,
        client: &Client,
        refresh_token: &str,
        resource: Option<&str>,
    ) -> Result<Issued, OAuthError> {
        let now = self.now();
        let gone = || OAuthError::invalid_grant("The refresh token is unknown, expired or revoked. Connect again.");
        let reused = || {
            OAuthError::invalid_grant(
                "The refresh token was already used, so every token from this connection is revoked. Connect again.",
            )
        };
        if self.config.prefixes.kind(refresh_token) != Kind::Refresh {
            return Err(gone());
        }
        let refresh_hash = token::digest(refresh_token);
        let Some(t) = self.storage.refresh_tokens(&refresh_hash).await? else { return Err(gone()) };
        if t.client_id != client.client_id {
            return Err(gone());
        }
        if resource.is_some_and(|r| !resource::same(r, &t.resource)) {
            return Err(OAuthError::bad("invalid_target", "resource isn't the one the token was issued for."));
        }
        let (successor, issued) = self.new_tokens(&t.family_id, &client.client_id, &t.subject, &t.resource, &t.scope);
        // A refresh token presented again after it was used may have leaked (RFC 9700, section 4.14.2), and nobody can
        // tell whether the app or someone else holds its successor, so `rotate` revokes the whole connection.
        match self.storage.rotate(&refresh_hash, now, &successor).await? {
            Rotation::Rotated => Ok(issued),
            Rotation::Reused => Err(reused()),
            Rotation::Dead | Rotation::Unknown => Err(gone()),
        }
    }

    /// Token revocation (RFC 7009): revokes the whole connection of an access or refresh token the client holds. A
    /// token that isn't the client's, or anyone's, changes nothing, and still succeeds.
    ///
    /// # Errors
    /// A malformed request or a client that didn't authenticate.
    pub async fn revoke(
        &self,
        body: &[u8],
        content_type: Option<&str>,
        authorization: Option<&str>,
    ) -> Result<(), OAuthError> {
        let (client, p) = self.client_request(body, content_type, authorization).await?;
        let Some(token) = p.get("token") else { return Err(OAuthError::invalid_request("token is required.")) };
        if let Some(family) = self.storage.family_of(&token::digest(token), &client.client_id).await? {
            self.storage.revoke_family(&family, self.now()).await?;
        }
        Ok(())
    }

    /// Ends every connection `subject` has to `resource`, whatever the app: their access and refresh tokens for it
    /// stop working, later refreshes and replays are refused, and a code they approved for it but no app has
    /// exchanged yet can't be. Their connections to other resources stay. Use it when someone loses access to one
    /// resource, such as a staff-only endpoint, without signing them out of the rest.
    ///
    /// `resource` matches as the authorization endpoint matches it (`resource::same`). Returns what it revoked;
    /// calling it again revokes nothing more and returns zeroes.
    ///
    /// ```
    /// # tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
    /// use oauth_provider::{Config, Provider, memory::MemoryStorage};
    ///
    /// let config = Config::new(
    ///     "https://mcp.example.com",
    ///     "https://app.example.com/oauth/authorize",
    ///     "https://mcp.example.com/mcp/admin",
    /// );
    /// let provider = Provider::new(config, MemoryStorage::new()).expect("a valid config");
    /// // Someone stopped being staff: end their connections to the admin endpoint.
    /// let revoked = provider.disconnect_resource("user-42", "https://mcp.example.com/mcp/admin").await?;
    /// println!("revoked {} connections ({} token pairs, {} codes)", revoked.families, revoked.tokens, revoked.codes);
    /// # Ok::<(), oauth_provider::StorageError>(())
    /// # }).unwrap();
    /// ```
    ///
    /// # Errors
    /// A storage error, or a storage that doesn't implement `Storage::disconnect_resource`.
    pub async fn disconnect_resource(&self, subject: &str, resource: &str) -> Result<Revoked, StorageError> {
        let resource = resource::find(resource, &self.config.resources).unwrap_or(resource);
        self.storage.disconnect_resource(subject, resource, self.now()).await
    }

    /// Token introspection (RFC 7662), for resource servers that hold one of the introspection secrets
    /// (`Config::with_introspection`), sent as `Authorization: Bearer <secret>`.
    ///
    /// # Errors
    /// `invalid_client` for a missing or wrong secret, or when introspection is off.
    pub async fn introspect(
        &self,
        body: &[u8],
        content_type: Option<&str>,
        authorization: Option<&str>,
    ) -> Result<Value, OAuthError> {
        let secret = bearer(authorization).unwrap_or_default();
        let given = token::digest(secret);
        let caller = (!secret.is_empty() && self.config.introspection_endpoint.is_some())
            .then(|| self.config.introspection.iter().find(|c| token::digests_match(&c.secret_hash, &given)))
            .flatten();
        let Some(caller) = caller else {
            return Err(OAuthError::unauthorized_bearer(
                "Send a resource server's introspection secret as a bearer token.",
            ));
        };
        let form = content_type
            .and_then(|v| v.split(';').next())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"));
        if !form {
            return Err(OAuthError::invalid_request("Send the request as a form."));
        }
        let p = std::str::from_utf8(body)
            .map_err(|_| "The request body isn't UTF-8.".to_string())
            .and_then(parse_params)
            .map_err(OAuthError::invalid_request)?;
        let Some(token) = p.get("token") else { return Err(OAuthError::invalid_request("token is required.")) };
        if self.config.prefixes.kind(token) != Kind::Access {
            return Ok(json!({"active": false}));
        }
        let Some(a) = self.storage.access(&token::digest(token), self.now()).await? else {
            return Ok(json!({"active": false}));
        };
        // A resource server learns only about tokens for its own resources (RFC 7662, section 4).
        if !caller.resources.iter().any(|r| resource::same(&a.resource, r)) {
            return Ok(json!({"active": false}));
        }
        Ok(json!({
            "active": true,
            "scope": a.scope,
            "client_id": a.client_id,
            "sub": a.subject,
            "aud": a.resource,
            "iss": self.config.issuer,
            "exp": a.expires_at.timestamp(),
            "token_type": "Bearer",
        }))
    }

    // Verifying bearer tokens.

    /// Verifies an access token for `resource`: live, issued by this server, and bound to that resource.
    ///
    /// # Errors
    /// A storage error (outer), or why the token was refused (inner).
    pub async fn verify(&self, token: &str, resource: &str) -> Result<Result<Verified, Refusal>, StorageError> {
        if token.is_empty() {
            return Ok(Err(Refusal::Invalid("Send the token as Authorization: Bearer <token>.".into())));
        }
        match self.config.prefixes.kind(token) {
            Kind::Access => {}
            Kind::Refresh => {
                return Ok(Err(Refusal::Invalid(
                    "That's a refresh token: exchange it at the token endpoint and send the access token.".into(),
                )));
            }
            Kind::Other => return Ok(Err(Refusal::Invalid("The token isn't one this server issued.".into()))),
        }
        let Some(a) = self.storage.access(&token::digest(token), self.now()).await? else {
            return Ok(Err(Refusal::Invalid("The access token is unknown, expired or revoked.".into())));
        };
        if !resource::same(&a.resource, resource) {
            return Ok(Err(Refusal::Invalid("The access token was issued for another server.".into())));
        }
        Ok(Ok(Verified {
            subject: a.subject,
            client_id: a.client_id,
            scopes: a.scope.split(' ').filter(|s| !s.is_empty()).map(str::to_string).collect(),
            resource: a.resource,
            expires_at: a.expires_at,
            family_id: Some(a.family_id),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn disconnecting_a_resource_matches_it_as_the_authorization_endpoint_does() {
        use crate::memory::MemoryStorage;
        use chrono::Duration;

        let admin = "https://mcp.example.com/mcp/admin";
        let mut config = Config::new(
            "https://mcp.example.com",
            "https://app.example.com/oauth/authorize",
            "https://mcp.example.com/mcp",
        );
        config.resources.push(admin.to_string());
        let p = Provider::new(config, MemoryStorage::new()).unwrap();
        let now = p.now();
        let code = |hash: &str, resource: &str| NewCode {
            code_hash: hash.into(),
            family_id: format!("fam-{hash}"),
            client_id: "abc".into(),
            subject: "user-1".into(),
            redirect_uri: "https://app.example/cb".into(),
            code_challenge: "c".repeat(43),
            resource: resource.into(),
            scope: "admin".into(),
            created_at: now,
            expires_at: now + Duration::minutes(10),
        };
        p.storage().insert_code(&code("a", admin)).await.unwrap();
        p.storage().insert_code(&code("m", "https://mcp.example.com/mcp")).await.unwrap();
        let revoked = p.disconnect_resource("user-1", "HTTPS://MCP.example.com/mcp/admin/").await.unwrap();
        assert_eq!(revoked, Revoked { families: 1, tokens: 0, codes: 1 });
        assert!(p.storage().code("a").await.unwrap().unwrap().used);
        assert!(!p.storage().code("m").await.unwrap().unwrap().used);
        assert_eq!(p.disconnect_resource("user-1", admin).await.unwrap(), Revoked::default());
    }

    #[test]
    fn a_parameter_sent_twice_is_refused() {
        assert_eq!(parse_params("a=1&b=2&c=").unwrap().len(), 2);
        assert!(parse_params("a=1&a=2").is_err());
    }

    #[test]
    fn the_bearer_token_is_read_from_the_header() {
        assert_eq!(bearer(None), None);
        assert_eq!(bearer(Some("Bearer abc")), Some("abc"));
        assert_eq!(bearer(Some("bearer  abc ")), Some("abc"));
        assert_eq!(bearer(Some("Basic abc")), Some(""));
        assert_eq!(bearer(Some("Bearer")), Some(""));
    }
}
