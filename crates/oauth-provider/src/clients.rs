//! The apps that can connect, and the rules for what they register.
//!
//! Apps register dynamically (RFC 7591, `POST /oauth/register`) or are known by a client ID metadata document: an
//! https URL that serves the app's name and redirect URIs (the MCP authorization spec's preferred way).
//!
//! - **Redirect URIs** are https, http only on a loopback address (any port, RFC 8252 section 7.3), or an app's own
//!   scheme (`cursor://...`). Never `file`, `about`, `blob`, `data`, `javascript`, `ws`, other http, or out-of-band. At
//!   most `MAX_REDIRECT_URIS`, each at most `MAX_URI_CHARS`.
//! - **Registrations** are accepted public or confidential: an unknown app is never blocked. The consent page says it
//!   isn't reviewed instead (`crate::consent`). Logo, policy and terms URLs are ignored, since they'd let an app
//!   decorate the consent page.
//! - **Metadata documents** must name themselves as their `client_id`, and their redirect URIs follow the same rules.

use chrono::{DateTime, Utc};
use serde_json::Value;
use subtle::ConstantTimeEq;
use url::{Host, Url};

use crate::names;

/// The most redirect URIs an app can register.
pub const MAX_REDIRECT_URIS: usize = 10;
/// The longest redirect URI, client ID or client URI, in characters.
pub const MAX_URI_CHARS: usize = 2000;
/// The largest client metadata document read, in bytes.
pub const MAX_DOCUMENT_BYTES: usize = 5 * 1024;
/// The client authentication methods a registration can ask for.
pub const AUTH_METHODS: [&str; 3] = ["none", "client_secret_basic", "client_secret_post"];

/// How an app came to be known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registration {
    /// Dynamic client registration (RFC 7591): its `client_id` is random.
    Dynamic,
    /// A client ID metadata document: its `client_id` is the document's URL.
    MetadataDocument,
}

impl Registration {
    /// As stored: `dynamic` or `metadata_document`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dynamic => "dynamic",
            Self::MetadataDocument => "metadata_document",
        }
    }

    /// From its stored form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "dynamic" => Some(Self::Dynamic),
            "metadata_document" => Some(Self::MetadataDocument),
            _ => None,
        }
    }
}

/// An app that can connect, as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client {
    /// The OAuth `client_id`: a random id, or the metadata document's URL.
    pub client_id: String,
    /// How it came to be known.
    pub registration: Registration,
    /// Its name, cleaned (`names::clean`).
    pub name: String,
    /// Its homepage, when it gave an https one.
    pub client_uri: Option<String>,
    /// Its redirect URIs.
    pub redirect_uris: Vec<String>,
    /// The SHA-256 of its secret (`crate::token::digest`), for a confidential app.
    pub secret_hash: Option<String>,
    /// When its metadata document was last fetched successfully.
    pub metadata_fetched_at: Option<DateTime<Utc>>,
    /// When it was made.
    pub created_at: DateTime<Utc>,
    /// When someone last approved a connection to it.
    pub last_connected_at: Option<DateTime<Utc>>,
}

impl Client {
    /// Whether the app has a secret, so the token endpoint needs it.
    #[must_use]
    pub const fn confidential(&self) -> bool {
        self.secret_hash.is_some()
    }

    /// Whether `secret` is the app's secret, compared in constant time.
    #[must_use]
    pub fn secret_matches(&self, secret: &str) -> bool {
        self.secret_hash
            .as_ref()
            .is_some_and(|h| bool::from(crate::token::digest(secret).as_bytes().ct_eq(h.as_bytes())))
    }
}

/// An app recognised by its metadata document's URL. TLS proves which domain serves the document, so these are shown
/// as verified. Not an allowlist: any other app can connect too.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownClient {
    /// The metadata document's URL.
    pub client_id: String,
    /// The name its document gives. Also protected from lookalikes.
    pub name: String,
    /// The redirect URIs its document gives, used when the document can't be fetched.
    pub redirect_uris: Vec<String>,
    /// The app runs on its maker's servers and calls for all its users from a few shared addresses (Claude on the web,
    /// ChatGPT): rate limits shouldn't count its users by address.
    pub hosted: bool,
}

impl KnownClient {
    /// A known app.
    #[must_use]
    pub fn new(client_id: &str, name: &str, redirect_uris: &[&str], hosted: bool) -> Self {
        Self {
            client_id: client_id.to_string(),
            name: name.to_string(),
            redirect_uris: redirect_uris.iter().map(|u| (*u).to_string()).collect(),
            hosted,
        }
    }
}

/// The spec's rules for a client ID that is a metadata document's URL: https, a host, a path other than `/`, no
/// fragment, no credentials, no dot segments.
#[must_use]
pub fn is_document_url(client_id: &str) -> bool {
    if !client_id.starts_with("https://") || client_id.len() > MAX_URI_CHARS {
        return false;
    }
    let Ok(u) = Url::parse(client_id) else { return false };
    // The parser removes dot segments, so check the raw path.
    let raw_path = client_id["https://".len()..].split_once('/').map_or("", |(_, p)| p);
    u.host_str().is_some_and(|h| !h.is_empty())
        && u.path() != "/"
        && !u.path().is_empty()
        && u.fragment().is_none()
        && u.username().is_empty()
        && u.password().is_none()
        && !raw_path
            .split(['/', '?'])
            .any(|s| s == "." || s == ".." || s.eq_ignore_ascii_case("%2e") || s.eq_ignore_ascii_case("%2e%2e"))
}

fn is_loopback_host(u: &Url) -> bool {
    match u.host() {
        Some(Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    }
}

/// Whether a URI is an http redirect to this computer.
#[must_use]
pub fn is_loopback(u: &Url) -> bool {
    u.scheme() == "http" && is_loopback_host(u)
}

/// Why a redirect URI can't be registered, or `None`.
#[must_use]
pub fn redirect_problem(uri: &str) -> Option<&'static str> {
    if uri.chars().count() > MAX_URI_CHARS || uri.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Some("is too long or has spaces");
    }
    let Ok(u) = Url::parse(uri) else { return Some("isn't an absolute URI") };
    if u.fragment().is_some() {
        return Some("can't have a fragment");
    }
    if !u.username().is_empty() || u.password().is_some() {
        return Some("can't have a user name or password");
    }
    match u.scheme() {
        "https" => (u.host_str().is_none_or(str::is_empty)).then_some("needs a host"),
        "http" => (!is_loopback_host(&u)).then_some("can use http only for localhost, 127.0.0.1 or [::1]; use https"),
        "file" | "about" | "blob" | "data" | "javascript" | "vbscript" | "ws" | "wss" | "ftp" | "urn" | "mailto"
        | "tel" | "sms" => Some("uses a scheme that apps can't redirect to"),
        _ => None,
    }
}

/// Whether `given` is one of the app's redirect URIs: exactly, or for a loopback URI with any port (RFC 8252, section
/// 7.3: a native app listens on whatever port is free).
#[must_use]
pub fn redirect_allowed(registered: &[String], given: &str) -> bool {
    if registered.iter().any(|r| r == given) {
        return true;
    }
    let Ok(g) = Url::parse(given) else { return false };
    if !is_loopback(&g) || g.fragment().is_some() || !g.username().is_empty() || g.password().is_some() {
        return false;
    }
    registered
        .iter()
        .filter_map(|r| Url::parse(r).ok())
        .any(|r| is_loopback(&r) && r.host() == g.host() && r.path() == g.path() && r.query() == g.query())
}

/// Where approving sends someone, for the consent page.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Destination {
    /// A website, by its host.
    Site(String),
    /// An app on the person's own computer (a loopback redirect).
    ThisComputer,
    /// Whatever app on their device registered this scheme (`cursor`).
    App(String),
}

/// Where a redirect URI sends the person.
#[must_use]
pub fn destination(uri: &str) -> Destination {
    match Url::parse(uri) {
        Ok(u) if is_loopback(&u) => Destination::ThisComputer,
        Ok(u) if u.scheme() == "https" => Destination::Site(u.host_str().unwrap_or_default().to_ascii_lowercase()),
        Ok(u) => Destination::App(u.scheme().to_string()),
        Err(_) => Destination::App(String::new()),
    }
}

/// A refused registration: RFC 7591's error code and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    /// `invalid_redirect_uri` or `invalid_client_metadata`.
    pub error: &'static str,
    /// A sentence saying why.
    pub description: String,
}

fn refused(error: &'static str, description: impl Into<String>) -> Refused {
    Refused { error, description: description.into() }
}

/// What a dynamic registration asked for, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationRequest {
    /// The app's name.
    pub name: String,
    /// Its homepage, when it gave an https one.
    pub client_uri: Option<String>,
    /// Its redirect URIs.
    pub redirect_uris: Vec<String>,
    /// `none`, `client_secret_basic` or `client_secret_post`.
    pub auth_method: String,
}

/// Checks a registration request's body (RFC 7591, section 2). Fields that aren't used (scope, logo, policy and terms
/// URLs, contacts) are ignored.
///
/// # Errors
/// What RFC 7591 calls `invalid_redirect_uri` or `invalid_client_metadata`, with a sentence saying why.
pub fn check_registration(body: &Value) -> Result<RegistrationRequest, Refused> {
    let Some(m) = body.as_object() else {
        return Err(refused("invalid_client_metadata", "The request body must be a JSON object."));
    };
    let uris = m.get("redirect_uris").and_then(Value::as_array);
    let Some(uris) = uris.filter(|u| !u.is_empty() && u.iter().all(Value::is_string)) else {
        return Err(refused("invalid_redirect_uri", "redirect_uris must be a list of URIs."));
    };
    if uris.len() > MAX_REDIRECT_URIS {
        return Err(refused("invalid_redirect_uri", format!("At most {MAX_REDIRECT_URIS} redirect_uris are allowed.")));
    }
    let mut redirect_uris: Vec<String> = vec![];
    for (i, u) in uris.iter().filter_map(Value::as_str).enumerate() {
        if let Some(why) = redirect_problem(u) {
            return Err(refused("invalid_redirect_uri", format!("redirect_uris[{i}] {why}.")));
        }
        if !redirect_uris.iter().any(|x| x == u) {
            redirect_uris.push(u.to_string());
        }
    }
    let list_has = |key: &str, wanted: &str| -> Result<(), Refused> {
        match m.get(key) {
            None | Some(Value::Null) => Ok(()),
            Some(Value::Array(a)) if a.iter().any(|v| v.as_str() == Some(wanted)) => Ok(()),
            Some(_) => Err(refused("invalid_client_metadata", format!("{key} must include {wanted}."))),
        }
    };
    list_has("grant_types", "authorization_code")?;
    list_has("response_types", "code")?;
    // RFC 7591's default is client_secret_basic.
    let auth_method = match m.get("token_endpoint_auth_method") {
        None | Some(Value::Null) => "client_secret_basic".to_string(),
        Some(Value::String(s)) if AUTH_METHODS.contains(&s.as_str()) => s.clone(),
        Some(_) => {
            return Err(refused(
                "invalid_client_metadata",
                format!("token_endpoint_auth_method must be one of: {}.", AUTH_METHODS.join(", ")),
            ));
        }
    };
    let name =
        m.get("client_name").and_then(Value::as_str).and_then(names::clean).unwrap_or_else(|| "Unnamed app".into());
    Ok(RegistrationRequest { name, client_uri: https_uri(m.get("client_uri")), redirect_uris, auth_method })
}

fn https_uri(v: Option<&Value>) -> Option<String> {
    v.and_then(Value::as_str)
        .filter(|u| u.starts_with("https://") && u.len() <= MAX_URI_CHARS && Url::parse(u).is_ok())
        .map(str::to_string)
}

/// A client metadata document, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Document {
    /// The app's name.
    pub name: String,
    /// Its homepage, when it gave an https one.
    pub client_uri: Option<String>,
    /// Its redirect URIs.
    pub redirect_uris: Vec<String>,
}

/// Why an app's metadata document couldn't be used: a sentence for the error page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentError(pub String);

/// Reads a client metadata document fetched from `client_id`. It must be a JSON object naming `client_id` as its
/// own, with at least one usable redirect URI; unusable ones are dropped. With no name, the host names it.
///
/// # Errors
/// Why the document can't be used.
pub fn parse_document(client_id: &str, body: &[u8]) -> Result<Document, DocumentError> {
    let bad = |why: &str| DocumentError(format!("The app's client metadata at {client_id} {why}."));
    if body.len() > MAX_DOCUMENT_BYTES {
        return Err(bad("is too large"));
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| bad("isn't valid JSON"))?;
    let Some(m) = v.as_object() else { return Err(bad("isn't a JSON object")) };
    if m.get("client_id").and_then(Value::as_str) != Some(client_id) {
        return Err(bad("is for a different client_id"));
    }
    let redirect_uris: Vec<String> = m
        .get("redirect_uris")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .filter(|u| redirect_problem(u).is_none())
                .take(MAX_REDIRECT_URIS)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    if redirect_uris.is_empty() {
        return Err(bad("has no usable redirect_uris"));
    }
    let host = Url::parse(client_id).ok().and_then(|u| u.host_str().map(str::to_string)).unwrap_or_default();
    let name = m.get("client_name").and_then(Value::as_str).and_then(names::clean).unwrap_or(host);
    Ok(Document { name, client_uri: https_uri(m.get("client_uri")), redirect_uris })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redirect_uris_follow_the_rules() {
        for ok in [
            "https://claude.ai/api/mcp/auth_callback",
            "http://localhost:33418/callback",
            "http://127.0.0.1/callback",
            "http://[::1]:8080/cb",
            "cursor://anysphere.cursor-mcp/oauth/callback",
            "com.example.app:/oauth",
        ] {
            assert_eq!(redirect_problem(ok), None, "{ok}");
        }
        for bad in [
            "http://evil.example/cb",
            "http://localhost.evil.example/cb",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "data:text/html,hi",
            "about:blank",
            "blob:https://a.example/x",
            "ws://localhost/x",
            "urn:ietf:wg:oauth:2.0:oob",
            "https://a.example/cb#frag",
            "https://user:pw@a.example/cb",
            "https://a.example/c b",
            "/relative",
        ] {
            assert!(redirect_problem(bad).is_some(), "{bad}");
        }
        assert!(redirect_problem(&format!("https://a.example/{}", "x".repeat(2000))).is_some());
    }

    #[test]
    fn loopback_redirects_match_on_any_port_and_others_exactly() {
        let reg = vec!["http://localhost/callback".to_string(), "https://a.example/cb".to_string()];
        assert!(redirect_allowed(&reg, "http://localhost:54321/callback"));
        assert!(redirect_allowed(&reg, "http://localhost/callback"));
        assert!(redirect_allowed(&reg, "https://a.example/cb"));
        assert!(!redirect_allowed(&reg, "http://127.0.0.1:54321/callback"), "another host");
        assert!(!redirect_allowed(&reg, "http://localhost:54321/other"));
        assert!(!redirect_allowed(&reg, "https://a.example/cb/"));
        assert!(!redirect_allowed(&reg, "https://a.example:8443/cb"));
        assert!(!redirect_allowed(&reg, "https://evil.example/cb"));
    }

    #[test]
    fn destinations_say_where_approving_sends_you() {
        assert_eq!(destination("https://Claude.ai/api/mcp/auth_callback"), Destination::Site("claude.ai".into()));
        assert_eq!(destination("http://127.0.0.1:9/cb"), Destination::ThisComputer);
        assert_eq!(destination("cursor://anysphere.cursor-mcp/oauth/callback"), Destination::App("cursor".into()));
    }

    #[test]
    fn metadata_document_urls_follow_the_spec() {
        assert!(is_document_url("https://claude.ai/oauth/claude-code-client-metadata"));
        for bad in [
            "http://claude.ai/x",
            "https://claude.ai",
            "https://claude.ai/",
            "https://claude.ai/x#f",
            "https://u:p@claude.ai/x",
            "https://claude.ai/a/../b",
            "https://claude.ai/a/%2e%2e/b",
            "abc123",
        ] {
            assert!(!is_document_url(bad), "{bad}");
        }
    }

    #[test]
    fn registrations_are_checked_and_default_to_a_secret() {
        let r = check_registration(&json!({"client_name": "Cursor\u{202E}",
            "redirect_uris": ["cursor://anysphere.cursor-mcp/oauth/callback"], "token_endpoint_auth_method": "none",
            "logo_uri": "https://evil.example/logo.png", "scope": "anything"}))
        .unwrap();
        assert_eq!((r.name.as_str(), r.auth_method.as_str()), ("Cursor", "none"));
        let r =
            check_registration(&json!({"redirect_uris": ["https://a.example/cb", "https://a.example/cb"]})).unwrap();
        assert_eq!(
            (r.name.as_str(), r.auth_method.as_str(), r.redirect_uris.len()),
            ("Unnamed app", "client_secret_basic", 1)
        );
        let e = |v: Value| check_registration(&v).unwrap_err();
        assert_eq!(e(json!([])).error, "invalid_client_metadata");
        assert_eq!(e(json!({})).error, "invalid_redirect_uri");
        assert_eq!(e(json!({"redirect_uris": ["http://evil.example/cb"]})).error, "invalid_redirect_uri");
        assert_eq!(e(json!({"redirect_uris": vec!["https://a.example/cb"; 11]})).error, "invalid_redirect_uri");
        assert_eq!(
            e(json!({"redirect_uris": ["https://a.example/cb"], "grant_types": ["client_credentials"]})).error,
            "invalid_client_metadata"
        );
        assert_eq!(
            e(json!({"redirect_uris": ["https://a.example/cb"], "token_endpoint_auth_method": "private_key_jwt"}))
                .error,
            "invalid_client_metadata"
        );
    }

    #[test]
    fn documents_must_name_themselves() {
        let id = "https://app.example/client.json";
        let ok = json!({"client_id": id, "client_name": "App", "redirect_uris": ["http://127.0.0.1/cb", "http://evil.example/x"]});
        let d = parse_document(id, ok.to_string().as_bytes()).unwrap();
        assert_eq!((d.name.as_str(), d.redirect_uris.len()), ("App", 1));
        let other = json!({"client_id": "https://other.example/c.json", "redirect_uris": ["https://a.example/cb"]});
        assert!(parse_document(id, other.to_string().as_bytes()).unwrap_err().0.contains("different client_id"));
        let none = json!({"client_id": id, "redirect_uris": []});
        assert!(parse_document(id, none.to_string().as_bytes()).is_err());
        assert!(parse_document(id, b"not json").is_err());
        assert!(parse_document(id, &vec![b' '; MAX_DOCUMENT_BYTES + 1]).unwrap_err().0.contains("too large"));
        let unnamed = json!({"client_id": id, "redirect_uris": ["https://a.example/cb"]});
        assert_eq!(parse_document(id, unnamed.to_string().as_bytes()).unwrap().name, "app.example");
    }
}
