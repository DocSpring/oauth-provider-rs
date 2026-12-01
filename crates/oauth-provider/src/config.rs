//! How the server is set up: its issuer and endpoints, the resources its tokens are for, scopes, token prefixes and
//! lifetimes, and the apps it recognises.

use chrono::Duration;
use url::Url;

use crate::clients::KnownClient;
use crate::token::Prefixes;

/// A resource server that may use the introspection endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntrospectionClient {
    /// The digest of the secret it presents as a bearer token.
    pub secret_hash: String,
    /// The resources whose tokens it may introspect.
    pub resources: Vec<String>,
}

/// A mistake in the setup.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("oauth-provider config: {0}")]
pub struct ConfigError(pub String);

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
#[non_exhaustive]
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
    /// The resource servers that may use the introspection endpoint.
    pub introspection: Vec<IntrospectionClient>,
    /// The resources tokens can be issued for (RFC 8707). The first is used when a request names none.
    pub resources: Vec<String>,
    /// The scopes a client may ask for. The first is used when a request names none.
    pub scopes: Vec<String>,
    /// Scopes to advertise for particular resources (their protected resource metadata, RFC 9728), when a resource
    /// shouldn't list every scope: a staff-only endpoint's scope stays off the public endpoint's metadata, so clients
    /// don't ask everyone for it. Resources not named here advertise `scopes`.
    pub resource_scopes: Vec<(String, Vec<String>)>,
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
    /// Allows http URLs on any host (`allow_http`): for development servers only.
    pub allow_http: bool,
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
            introspection: vec![],
            authorization_endpoint: authorization_endpoint.to_string(),
            resources: vec![resource.to_string()],
            scopes: vec!["mcp".to_string()],
            resource_scopes: vec![],
            metadata_documents: true,
            prefixes: Prefixes::default(),
            lifetimes: Lifetimes::default(),
            known_clients: vec![],
            protected_names: vec![],
            service_name: "This service".to_string(),
            service_documentation: None,
            allow_http: false,
            issuer,
        }
    }

    /// Sets the scopes clients may ask for; the first is the default.
    #[must_use]
    pub fn with_scopes(mut self, scopes: &[&str]) -> Self {
        self.scopes = scopes.iter().map(|s| (*s).to_string()).collect();
        self
    }

    /// The scopes a resource's metadata advertises (it must also be one of `resources`). Without this, a resource
    /// advertises every scope in `scopes`.
    #[must_use]
    pub fn with_resource_scopes(mut self, resource: &str, scopes: &[&str]) -> Self {
        let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_string()).collect();
        self.resource_scopes.retain(|(r, _)| r != resource);
        self.resource_scopes.push((resource.to_string(), scopes));
        self
    }

    /// The scopes a resource advertises.
    #[must_use]
    pub fn scopes_for(&self, resource: &str) -> &[String] {
        self.resource_scopes.iter().find(|(r, _)| r == resource).map_or(&self.scopes, |(_, s)| s)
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

    /// Allows http URLs on any host, not just localhost: for a development server reached by its LAN name. Never in
    /// production, where tokens and codes would cross the network in the clear.
    #[must_use]
    pub const fn allow_http(mut self) -> Self {
        self.allow_http = true;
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

    /// Turns on token introspection (RFC 7662) at `<issuer>/oauth/introspect`, and lets a resource server that
    /// presents this secret as a bearer token introspect tokens for `resources` (only those: RFC 7662, section 4).
    /// Pass the secret's digest (`crate::token::digest`), not the secret. Call it once for each resource server.
    #[must_use]
    pub fn with_introspection(mut self, secret_hash: &str, resources: &[&str]) -> Self {
        self.introspection_endpoint = Some(format!("{}/oauth/introspect", self.issuer));
        self.introspection.push(IntrospectionClient {
            secret_hash: secret_hash.to_string(),
            resources: resources.iter().map(|r| (*r).to_string()).collect(),
        });
        self
    }

    /// Checks the setup: called by `Provider::new`, so a mistake fails at startup rather than on a request.
    ///
    /// # Errors
    /// What's wrong.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: String| Err(ConfigError(m));
        let web_url = |name: &str, u: &str| -> Result<(), ConfigError> {
            let Ok(url) = Url::parse(u) else { return Err(ConfigError(format!("{name} isn't a URL: {u}"))) };
            let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            if url.scheme() != "https" && !(url.scheme() == "http" && (local || self.allow_http)) {
                return Err(ConfigError(format!("{name} must be https (http only for localhost): {u}")));
            }
            if url.query().is_some() || url.fragment().is_some() {
                return Err(ConfigError(format!("{name} can't have a query or fragment: {u}")));
            }
            Ok(())
        };
        web_url("issuer", &self.issuer)?;
        web_url("authorization_endpoint", &self.authorization_endpoint)?;
        web_url("token_endpoint", &self.token_endpoint)?;
        web_url("revocation_endpoint", &self.revocation_endpoint)?;
        if self.resources.is_empty() {
            return bad("at least one resource is needed".into());
        }
        for r in &self.resources {
            web_url("resource", r)?;
        }
        if self.scopes.is_empty() || self.scopes.iter().any(|s| s.is_empty() || s.contains(' ')) {
            return bad("at least one scope is needed, and scopes can't be empty or contain spaces".into());
        }
        for (resource, scopes) in &self.resource_scopes {
            if !self.resources.contains(resource) {
                return bad(format!("resource scopes name {resource}, which isn't one of the resources"));
            }
            if scopes.is_empty() || scopes.iter().any(|s| !self.scopes.contains(s)) {
                return bad(format!("{resource}'s scopes must be some of the server's scopes: {scopes:?}"));
            }
        }
        let p = &self.prefixes;
        if p.access.is_empty()
            || p.refresh.is_empty()
            || p.access == p.refresh
            || p.access.starts_with(&p.refresh)
            || p.refresh.starts_with(&p.access)
        {
            return bad("the access and refresh token prefixes must be set and distinct".into());
        }
        for c in &self.introspection {
            for r in &c.resources {
                if !self.resources.contains(r) {
                    return bad(format!("an introspection client names a resource that isn't configured: {r}"));
                }
            }
        }
        Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ok() -> Config {
        Config::new("https://mcp.example.com", "https://app.example.com/oauth/authorize", "https://mcp.example.com/mcp")
    }

    #[test]
    fn mistakes_are_caught_at_startup() {
        assert_eq!(ok().validate(), Ok(()));
        assert!(
            Config::new("http://localhost:5150", "http://localhost:5150/oauth/authorize", "http://localhost:5150/mcp")
                .validate()
                .is_ok()
        );
        let bad = |c: Config| c.validate().unwrap_err().0;
        assert!(
            bad(Config::new("http://mcp.example.com", "https://a.example/o", "https://mcp.example.com/mcp"))
                .contains("https")
        );
        assert!(
            bad(Config::new("https://mcp.example.com?x=1", "https://a.example/o", "https://m.example/mcp"))
                .contains("query")
        );
        assert!(bad(ok().with_scopes(&[])).contains("scope"));
        assert!(bad(ok().with_scopes(&["a b"])).contains("scope"));
        let mut c = ok();
        c.resources.clear();
        assert!(bad(c).contains("resource"));
        let same = Prefixes { access: "x_".into(), refresh: "x_".into(), client_secret: "y_".into() };
        assert!(bad(ok().with_prefixes(same)).contains("prefixes"));
        assert!(bad(ok().with_introspection("h", &["https://elsewhere.example/"])).contains("isn't configured"));
    }

    #[test]
    fn a_resource_can_advertise_some_of_the_scopes() {
        let admin = "https://mcp.example.com/mcp/admin";
        let c = ok()
            .with_scopes(&["mcp", "admin"])
            .with_resource(admin)
            .with_resource_scopes("https://mcp.example.com/mcp", &["mcp"])
            .with_resource_scopes(admin, &["admin"]);
        assert_eq!(c.validate(), Ok(()));
        assert_eq!(c.scopes_for("https://mcp.example.com/mcp"), ["mcp"]);
        assert_eq!(c.scopes_for(admin), ["admin"]);
        assert_eq!(ok().with_scopes(&["mcp", "admin"]).scopes_for(admin), ["mcp", "admin"], "everything by default");
        let bad = |c: Config| c.validate().unwrap_err().0;
        assert!(bad(ok().with_resource_scopes("https://elsewhere.example/mcp", &["mcp"])).contains("isn't one of"));
        assert!(bad(ok().with_resource_scopes("https://mcp.example.com/mcp", &["nope"])).contains("some of"));
    }
}
