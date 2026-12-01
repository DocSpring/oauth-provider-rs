//! How the server is set up: its issuer and endpoints, the resources its tokens are for, scopes, token prefixes and
//! lifetimes, and the apps it recognises.

use chrono::Duration;

use crate::clients::KnownClient;
use crate::token::Prefixes;

/// How long things last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lifetimes {
    /// An access token: 1 hour by default.
    pub access: Duration,
    /// A refresh token: 90 days by default. Each refresh issues a new one, so this is how long a client can go unused
    /// before it has to connect again.
    pub refresh: Duration,
    /// An authorization code: 10 minutes by default.
    pub code: Duration,
    /// A client metadata document is fetched again after this: 24 hours by default.
    pub document_refresh: Duration,
    /// A document that couldn't be fetched isn't tried again for this: 5 minutes by default.
    pub document_retry: Duration,
}

impl Default for Lifetimes {
    fn default() -> Self {
        Self {
            access: Duration::hours(1),
            refresh: Duration::days(90),
            code: Duration::minutes(10),
            document_refresh: Duration::hours(24),
            document_retry: Duration::minutes(5),
        }
    }
}

/// The server's setup. Build it with `Config::new` and the `with_*` methods.
#[derive(Debug, Clone)]
pub struct Config {
    /// The issuer (RFC 8414): an https URL with no query or fragment, such as `https://mcp.example.com`. The `iss` in
    /// every authorization response (RFC 9207).
    pub issuer: String,
    /// Where a person approves: the consent page, which may be on another host than the issuer (where your sign-in
    /// session is), such as `https://app.example.com/oauth/authorize`.
    pub authorization_endpoint: String,
    /// `<issuer>/oauth/token` by default.
    pub token_endpoint: String,
    /// `<issuer>/oauth/register` by default; `None` turns dynamic registration off.
    pub registration_endpoint: Option<String>,
    /// `<issuer>/oauth/revoke` by default.
    pub revocation_endpoint: String,
    /// `<issuer>/oauth/introspect` when introspection is on (`with_introspection`).
    pub introspection_endpoint: Option<String>,
    /// The digests of the secrets resource servers present to the introspection endpoint.
    pub introspection_secret_hashes: Vec<String>,
    /// The resources tokens can be issued for (RFC 8707). The first is used when a request names none.
    pub resources: Vec<String>,
    /// The scopes a client may ask for. The first is used when a request names none.
    pub scopes: Vec<String>,
    /// Whether clients may use client ID metadata documents.
    pub metadata_documents: bool,
    /// The prefixes of issued secrets.
    pub prefixes: Prefixes,
    /// How long things last.
    pub lifetimes: Lifetimes,
    /// Apps recognised by their metadata document's URL, shown as verified.
    pub known_clients: Vec<KnownClient>,
    /// Names an unverified app mustn't look like, besides the known apps' own: your product's name, your company's.
    pub protected_names: Vec<String>,
    /// Your product's name, as consent pages say it ("Example hasn't reviewed this app").
    pub service_name: String,
    /// A page about connecting, for the metadata documents.
    pub service_documentation: Option<String>,
}

fn trimmed(s: &str) -> String {
    s.trim_end_matches('/').to_string()
}

impl Config {
    /// A server with this issuer, consent page and resource, with defaults for everything else.
    #[must_use]
    pub fn new(issuer: &str, authorization_endpoint: &str, resource: &str) -> Self {
        let issuer = trimmed(issuer);
        Self {
            token_endpoint: format!("{issuer}/oauth/token"),
            registration_endpoint: Some(format!("{issuer}/oauth/register")),
            revocation_endpoint: format!("{issuer}/oauth/revoke"),
            introspection_endpoint: None,
            introspection_secret_hashes: vec![],
            authorization_endpoint: authorization_endpoint.to_string(),
            resources: vec![resource.to_string()],
            scopes: vec!["mcp".to_string()],
            metadata_documents: true,
            prefixes: Prefixes::default(),
            lifetimes: Lifetimes::default(),
            known_clients: vec![],
            protected_names: vec![],
            service_name: "This service".to_string(),
            service_documentation: None,
            issuer,
        }
    }

    /// Sets the scopes clients may ask for; the first is the default.
    #[must_use]
    pub fn with_scopes(mut self, scopes: &[&str]) -> Self {
        self.scopes = scopes.iter().map(|s| (*s).to_string()).collect();
        self
    }

    /// Adds a resource tokens can be issued for.
    #[must_use]
    pub fn with_resource(mut self, resource: &str) -> Self {
        self.resources.push(resource.to_string());
        self
    }

    /// Sets the token prefixes.
    #[must_use]
    pub fn with_prefixes(mut self, prefixes: Prefixes) -> Self {
        self.prefixes = prefixes;
        self
    }

    /// Sets the lifetimes.
    #[must_use]
    pub fn with_lifetimes(mut self, lifetimes: Lifetimes) -> Self {
        self.lifetimes = lifetimes;
        self
    }

    /// Adds apps recognised by their metadata document's URL. Their names are protected from lookalikes.
    #[must_use]
    pub fn with_known_clients(mut self, clients: impl IntoIterator<Item = KnownClient>) -> Self {
        self.known_clients.extend(clients);
        self
    }

    /// Adds names an unverified app mustn't look like.
    #[must_use]
    pub fn with_protected_names(mut self, names: &[&str]) -> Self {
        self.protected_names.extend(names.iter().map(|n| (*n).to_string()));
        self
    }

    /// Sets the product's name, for consent pages, and protects it from lookalikes.
    #[must_use]
    pub fn with_service_name(mut self, name: &str) -> Self {
        self.service_name = name.to_string();
        if !self.protected_names.iter().any(|n| n == name) {
            self.protected_names.push(name.to_string());
        }
        self
    }

    /// Sets the page about connecting.
    #[must_use]
    pub fn with_service_documentation(mut self, url: &str) -> Self {
        self.service_documentation = Some(url.to_string());
        self
    }

    /// Turns dynamic client registration off.
    #[must_use]
    pub fn without_dynamic_registration(mut self) -> Self {
        self.registration_endpoint = None;
        self
    }

    /// Turns client ID metadata documents off.
    #[must_use]
    pub fn without_metadata_documents(mut self) -> Self {
        self.metadata_documents = false;
        self
    }

    /// Turns on token introspection (RFC 7662) at `<issuer>/oauth/introspect`, for resource servers that present one
    /// of these secrets as a bearer token. Store the secrets' digests (`crate::token::digest`), not the secrets.
    #[must_use]
    pub fn with_introspection(mut self, secret_hashes: &[&str]) -> Self {
        self.introspection_endpoint = Some(format!("{}/oauth/introspect", self.issuer));
        self.introspection_secret_hashes = secret_hashes.iter().map(|h| (*h).to_string()).collect();
        self
    }

    /// The known app with this `client_id`.
    #[must_use]
    pub fn known(&self, client_id: &str) -> Option<&KnownClient> {
        self.known_clients.iter().find(|k| k.client_id == client_id)
    }

    /// Every protected name: the known apps' and `protected_names`.
    pub fn protected(&self) -> impl Iterator<Item = &str> {
        self.known_clients.iter().map(|k| k.name.as_str()).chain(self.protected_names.iter().map(String::as_str))
    }
}
