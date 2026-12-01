//! `oauth-provider` on axum.
//!
//! - `endpoints`: the JSON endpoints a client calls itself. Both metadata documents, dynamic registration, token,
//!   revocation and introspection, at the paths the `Config` names. They answer in OAuth's error shape, are never
//!   cached, and allow any origin (with CORS preflights), so a browser-based MCP client can use them. Mount them on
//!   the issuer's host.
//! - `authorize`: the authorization endpoint, which a person opens in their browser, at `authorization_endpoint`'s
//!   path. Your app supplies the person and the pages through `AuthorizeApp`: who's signed in, the sign-in and
//!   sign-up redirect, the consent page's markup, CSRF and the decision. Mount it on the host where your sign-in
//!   session is.
//! - `require_bearer`: middleware for the protected resource (your MCP server). A request without a live token for
//!   the resource gets a 401 whose `WWW-Authenticate` points at the resource's metadata, which is how MCP clients
//!   discover the authorization server. A live token's grant is in the request's extensions (`Authorized`).
//!
//! Rate limits are yours to add: wrap these routers in your own limiter. Anyone can start an authorization with any
//! metadata document URL, so limit `/oauth/authorize` by address (`Provider::fetch_needed` says when a request would
//! fetch), and count refused token requests by address.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::{FromRequestParts, RawQuery, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use oauth_provider::consent::Screen;
use oauth_provider::{
    AuthorizationRequest, Client, OAuthError, Provider, Refusal, Storage, Verified, Verify, bearer, parse_params,
};
use serde_json::{Value, json};

fn path_of(url: &str) -> String {
    url::Url::parse(url).map_or_else(|_| url.to_string(), |u| u.path().to_string())
}

fn no_store(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    res
}

/// A JSON response from an OAuth endpoint: never cached, readable from any origin.
fn json_response(status: StatusCode, v: &Value) -> Response {
    let mut res = no_store((status, axum::Json(v)).into_response());
    res.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    res
}

fn oauth_error(e: &OAuthError) -> Response {
    let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST);
    let mut res = json_response(status, &e.body());
    if let Some(v) = e.challenge.as_deref().and_then(|c| HeaderValue::from_str(c).ok()) {
        res.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    res
}

async fn preflight() -> Response {
    let mut res = StatusCode::NO_CONTENT.into_response();
    let h = res.headers_mut();
    h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    h.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, OPTIONS"));
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("authorization, content-type, mcp-protocol-version"),
    );
    h.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("86400"));
    res
}

fn header_str(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// The JSON endpoints: `/.well-known/oauth-authorization-server`, each resource's protected resource metadata (and
/// the first's at `/.well-known/oauth-protected-resource`, where clients look when they get no `WWW-Authenticate`),
/// and registration, token, revocation and introspection at the paths of the URLs in the `Config`.
pub fn endpoints<S: Storage>(provider: Arc<Provider<S>>) -> Router {
    let c = provider.config();
    let metadata = || {
        get(|State(p): State<Arc<Provider<S>>>| async move {
            json_response(StatusCode::OK, &p.authorization_server_metadata())
        })
        .options(preflight)
    };
    let mut r: Router<Arc<Provider<S>>> = Router::new()
        .route("/.well-known/oauth-authorization-server", metadata())
        .route(&path_of(&c.token_endpoint), post(token::<S>).options(preflight))
        .route(&path_of(&c.revocation_endpoint), post(revoke::<S>).options(preflight));
    let mut metadata_paths: Vec<(String, String)> = vec![];
    for (i, resource) in c.resources.iter().enumerate() {
        metadata_paths.push((path_of(&oauth_provider::resource::metadata_url(resource)), resource.clone()));
        if i == 0 {
            metadata_paths.push(("/.well-known/oauth-protected-resource".into(), resource.clone()));
        }
    }
    metadata_paths.dedup_by(|a, b| a.0 == b.0);
    for (path, resource) in metadata_paths {
        r = r.route(
            &path,
            get(move |State(p): State<Arc<Provider<S>>>| {
                let resource = resource.clone();
                async move { json_response(StatusCode::OK, &p.protected_resource_metadata(&resource)) }
            })
            .options(preflight),
        );
    }
    // RFC 8414, section 3: an issuer with a path has its metadata at the well-known path followed by that path.
    let issuer_path = path_of(&c.issuer);
    let issuer_path = issuer_path.trim_end_matches('/');
    if !issuer_path.is_empty() {
        r = r.route(&format!("/.well-known/oauth-authorization-server{issuer_path}"), metadata());
    }
    if let Some(reg) = &c.registration_endpoint {
        r = r.route(&path_of(reg), post(register::<S>).options(preflight));
    }
    if let Some(i) = &c.introspection_endpoint {
        r = r.route(&path_of(i), post(introspect::<S>).options(preflight));
    }
    r.with_state(provider)
}

async fn register<S: Storage>(State(p): State<Arc<Provider<S>>>, body: Bytes) -> Response {
    match p.register(&body).await {
        Ok(v) => json_response(StatusCode::CREATED, &v),
        Err(e) => oauth_error(&e),
    }
}

async fn token<S: Storage>(State(p): State<Arc<Provider<S>>>, headers: HeaderMap, body: Bytes) -> Response {
    let ct = header_str(&headers, header::CONTENT_TYPE);
    let auth = header_str(&headers, header::AUTHORIZATION);
    match p.token(&body, ct, auth).await {
        Ok(issued) => json_response(StatusCode::OK, &issued.body()),
        Err(e) => oauth_error(&e),
    }
}

async fn revoke<S: Storage>(State(p): State<Arc<Provider<S>>>, headers: HeaderMap, body: Bytes) -> Response {
    let ct = header_str(&headers, header::CONTENT_TYPE);
    let auth = header_str(&headers, header::AUTHORIZATION);
    match p.revoke(&body, ct, auth).await {
        Ok(()) => json_response(StatusCode::OK, &json!({})),
        Err(e) => oauth_error(&e),
    }
}

async fn introspect<S: Storage>(State(p): State<Arc<Provider<S>>>, headers: HeaderMap, body: Bytes) -> Response {
    let ct = header_str(&headers, header::CONTENT_TYPE);
    let auth = header_str(&headers, header::AUTHORIZATION);
    match p.introspect(&body, ct, auth).await {
        Ok(v) => json_response(StatusCode::OK, &v),
        Err(e) => oauth_error(&e),
    }
}

// The authorization endpoint.

/// The person at the consent page, as your app knows them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Viewer {
    /// Your app's id for them; tokens act as this subject.
    pub subject: String,
    /// Their account was created just now, inside this authorization (they signed up to connect this app). The
    /// consent page can say "Your account is ready" instead of showing the usual account line.
    pub just_signed_up: bool,
}

/// What the consent page needs: the app, what to say about it, and the fields its form must post back.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConsentPage {
    /// The app asking to connect.
    pub client: Client,
    /// What the crate decided about the app (verified, unreviewed, lookalike) and where approving sends the person.
    pub screen: Screen,
    /// `screen.about(service_name)`: one or two sentences on who the app is and where approving sends the person.
    pub about: String,
    /// `screen.warning()`: the one warning to show, if any.
    pub warning: Option<String>,
    /// The scopes the app asked for.
    pub scopes: Vec<String>,
    /// The person approving.
    pub viewer: Viewer,
    /// Hidden fields the form must post back unchanged, besides your CSRF token and `decision` (`approve` or
    /// `deny`). Post to the same path.
    pub hidden: Vec<(String, String)>,
    /// Where the form redirects to after a decision: the app's origin, or its own scheme. Don't use it for a
    /// `form-action` CSP: Chrome checks every hop after the post, so clients whose callback redirects again (a
    /// loopback relay) are blocked after approval. The adapter adds `X-Frame-Options: DENY`; set
    /// `frame-ancestors 'none'` in your CSP too, and leave `form-action` out.
    #[deprecated(
        since = "0.1.3",
        note = "a form-action CSP breaks clients whose callback redirects again; leave form-action out"
    )]
    pub form_action: Option<String>,
}

/// What the person decided, from the consent form.
#[derive(Debug)]
#[non_exhaustive]
pub enum Decision {
    /// Approved: issue a code for `subject` with `scopes`. `None` grants what the app asked for; your app may narrow
    /// them or add its own (`org:acme`).
    Approve {
        /// Your app's id for the person.
        subject: String,
        /// The scopes to grant.
        scopes: Option<Vec<String>>,
    },
    /// Cancelled: back to the app with `access_denied`.
    Deny,
    /// Send this instead (a CSRF failure, a session that's too old to approve: send them to sign in again).
    Respond(Response),
}

/// The pages and the person, which your app supplies.
#[async_trait]
pub trait AuthorizeApp: Send + Sync + 'static {
    /// The signed-in person, if they signed in recently enough to approve a connection (MCP clients get long-lived
    /// access, so ask for a recent sign-in: Talira uses 15 minutes).
    async fn viewer(&self, parts: &mut Parts) -> Option<Viewer>;

    /// Sends someone who isn't signed in to sign in or sign up, then back to `return_to` (a path and query on this
    /// host). The page can name the app (`client.name`, with `oauth_provider::names` for the lookalike warning).
    /// Note in their session when an account is created on the way, so `viewer` can report `just_signed_up`.
    async fn sign_in(&self, parts: &mut Parts, return_to: String, client: &Client) -> Response;

    /// Renders the consent page.
    async fn consent_page(&self, parts: &mut Parts, page: ConsentPage) -> Response;

    /// Renders an error page for a request that can't go back to the app: `message` says what's wrong.
    async fn error_page(&self, parts: &mut Parts, status: StatusCode, message: &str) -> Response;

    /// Reads the consent form's decision: checks your CSRF token and that the person is still signed in recently
    /// enough, and clears any `just_signed_up` marker for this app (`form["client_id"]`).
    async fn decision(&self, parts: &mut Parts, form: &HashMap<String, String>) -> Decision;

    /// Adjusts the redirect back to the app after an approval or a cancel, before it's sent: clear a cookie (the
    /// `just_signed_up` marker), log the connection. The default sends it as it is.
    async fn finish(&self, _parts: &mut Parts, _client: &Client, _approved: bool, response: Response) -> Response {
        response
    }
}

struct AuthorizeState<S: Storage, A: AuthorizeApp> {
    provider: Arc<Provider<S>>,
    app: Arc<A>,
}

impl<S: Storage, A: AuthorizeApp> Clone for AuthorizeState<S, A> {
    fn clone(&self) -> Self {
        Self { provider: self.provider.clone(), app: self.app.clone() }
    }
}

fn see_other(to: &str) -> Response {
    let mut res = StatusCode::SEE_OTHER.into_response();
    let h = res.headers_mut();
    if let Ok(v) = HeaderValue::from_str(to) {
        h.insert(header::LOCATION, v);
    }
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    // The code is in the URL: the app's page must not see this one in a Referer.
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    res
}

fn page_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store"));
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    // `same-origin`, not `no-referrer`: with `no-referrer` a browser posts the consent form with `Origin: null`, so the
    // app can't check that the decision came from its own page. Other sites still get no Referer.
    h.insert(header::REFERRER_POLICY, HeaderValue::from_static("same-origin"));
    res
}

/// The authorization endpoint, at `authorization_endpoint`'s path: GET shows the consent page (or sends the person to
/// sign in first), POST takes the decision.
pub fn authorize<S: Storage, A: AuthorizeApp>(provider: Arc<Provider<S>>, app: Arc<A>) -> Router {
    let path = path_of(&provider.config().authorization_endpoint);
    Router::new()
        .route(&path, get(authorize_form::<S, A>).post(authorize_decision::<S, A>))
        .with_state(AuthorizeState { provider, app })
}

async fn checked<S: Storage, A: AuthorizeApp>(
    st: &AuthorizeState<S, A>,
    parts: &mut Parts,
    p: &HashMap<String, String>,
) -> Result<AuthorizationRequest, Box<Response>> {
    match st.provider.authorization(p).await {
        Ok(req) => Ok(req),
        Err(e) => {
            let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_REQUEST);
            Err(Box::new(page_headers(st.app.error_page(parts, status, &e.message).await)))
        }
    }
}

async fn authorize_form<S: Storage, A: AuthorizeApp>(
    State(st): State<AuthorizeState<S, A>>,
    RawQuery(raw): RawQuery,
    req: Request,
) -> Response {
    let (mut parts, _) = req.into_parts();
    let p = match parse_params(raw.as_deref().unwrap_or_default()) {
        Ok(p) => p,
        Err(why) => return page_headers(st.app.error_page(&mut parts, StatusCode::BAD_REQUEST, &why).await),
    };
    let req = match checked(&st, &mut parts, &p).await {
        Ok(r) => r,
        Err(res) => return *res,
    };
    let Some(viewer) = st.app.viewer(&mut parts).await else {
        let return_to = req.return_to(&st.provider.config().authorization_endpoint);
        return st.app.sign_in(&mut parts, return_to, &req.client).await;
    };
    let screen = st.provider.consent(&req);
    let page = ConsentPage {
        about: screen.about(&st.provider.config().service_name),
        warning: screen.warning(),
        client: req.client.clone(),
        screen,
        scopes: req.scopes.clone(),
        viewer,
        hidden: req.params.clone(),
        #[allow(deprecated)]
        form_action: req.form_action_source(),
    };
    page_headers(st.app.consent_page(&mut parts, page).await)
}

async fn authorize_decision<S: Storage, A: AuthorizeApp>(
    State(st): State<AuthorizeState<S, A>>,
    req: Request,
) -> Response {
    let (mut parts, body) = req.into_parts();
    let Ok(body) = axum::body::to_bytes(body, 64 * 1024).await else {
        let why = "The form is too large.";
        return page_headers(st.app.error_page(&mut parts, StatusCode::PAYLOAD_TOO_LARGE, why).await);
    };
    let form =
        match std::str::from_utf8(&body).map_err(|_| "The form couldn't be read.".to_string()).and_then(parse_params) {
            Ok(f) => f,
            Err(why) => return page_headers(st.app.error_page(&mut parts, StatusCode::BAD_REQUEST, &why).await),
        };
    let decision = st.app.decision(&mut parts, &form).await;
    if let Decision::Respond(res) = decision {
        return res;
    }
    let req = match checked(&st, &mut parts, &form).await {
        Ok(r) => r,
        Err(res) => return *res,
    };
    match decision {
        Decision::Approve { subject, scopes } => {
            let scopes = scopes.unwrap_or_else(|| req.scopes.clone());
            match st.provider.approve(&req, &subject, &scopes).await {
                Ok(to) => st.app.finish(&mut parts, &req.client, true, see_other(&to)).await,
                Err(_) => {
                    let msg = "Something went wrong on the server. Try connecting again.";
                    page_headers(st.app.error_page(&mut parts, StatusCode::INTERNAL_SERVER_ERROR, msg).await)
                }
            }
        }
        Decision::Deny => st.app.finish(&mut parts, &req.client, false, see_other(&st.provider.deny(&req))).await,
        Decision::Respond(res) => res,
    }
}

// The protected resource.

/// A request's verified grant, put in its extensions by `require_bearer`.
#[derive(Debug, Clone)]
pub struct Authorized(pub Verified);

impl<S: Send + Sync> FromRequestParts<S> for Authorized {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts.extensions.get::<Self>().cloned().ok_or(StatusCode::UNAUTHORIZED)
    }
}

/// The response for a refused bearer token: a 401 for a missing or dead token, a 403 for missing scopes, and a 503
/// when the token couldn't be checked. The 401 and 403 carry the verifier's `WWW-Authenticate` challenge.
pub fn refused(verifier: &dyn Verify, refusal: &Refusal) -> Response {
    let (status, body) = match refusal {
        Refusal::Unavailable(why) => {
            let body = json!({"error": "temporarily_unavailable", "error_description": why});
            let mut res = (StatusCode::SERVICE_UNAVAILABLE, axum::Json(body)).into_response();
            res.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
            return res;
        }
        Refusal::Missing => (
            StatusCode::UNAUTHORIZED,
            json!({"error": "unauthorized", "error_description": "This needs an access token."}),
        ),
        Refusal::InsufficientScope { scope } => (
            StatusCode::FORBIDDEN,
            json!({"error": "insufficient_scope", "error_description": format!("This needs the scopes: {scope}.")}),
        ),
        Refusal::Invalid(why) => {
            (StatusCode::UNAUTHORIZED, json!({"error": "invalid_token", "error_description": why}))
        }
        _ => (StatusCode::UNAUTHORIZED, json!({"error": "invalid_token"})),
    };
    let mut res = (status, axum::Json(body)).into_response();
    if let Ok(v) = HeaderValue::from_str(&verifier.challenge(refusal)) {
        res.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    res
}

/// Middleware that lets through only requests with a live bearer token for the verifier's resource, and puts the
/// grant in their extensions (`Authorized`). CORS preflights pass. Use it with
/// `axum::middleware::from_fn_with_state(verifier, require_bearer)`, where `verifier` is an `Arc<dyn Verify>`.
pub async fn require_bearer(State(verifier): State<Arc<dyn Verify>>, mut req: Request, next: Next) -> Response {
    if req.method() == Method::OPTIONS {
        return next.run(req).await;
    }
    let token = bearer(header_str(req.headers(), header::AUTHORIZATION));
    match verifier.verify(token).await {
        Ok(v) => {
            req.extensions_mut().insert(Authorized(v));
            next.run(req).await
        }
        Err(refusal) => refused(&*verifier, &refusal),
    }
}
