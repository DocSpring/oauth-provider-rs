//! The whole flow through the axum routes, as an MCP client and a person would go through it: discovery, registration
//! or a client metadata document, sign-in, consent, the code exchange, using and refreshing tokens, reuse detection,
//! revocation and introspection. Ported from Talira's OAuth suite.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::http::request::Parts;
use axum::http::{Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use base64::Engine;
use chrono::{DateTime, Duration, TimeZone, Utc};
use oauth_provider::memory::MemoryStorage;
use oauth_provider::token::{digest, pkce_challenge};
use oauth_provider::{Config, Documents, KnownClient, Provider, ResourceVerifier, Verify};
use oauth_provider_axum::{
    AuthorizeApp, Authorized, ConsentPage, Decision, Viewer, authorize, endpoints, require_bearer,
};
use serde_json::{Value, json};
use tower::ServiceExt;

const ISSUER: &str = "https://mcp.example.com";
const RESOURCE: &str = "https://mcp.example.com/mcp";
const CLAUDE: &str = "https://claude.ai/oauth/mcp-oauth-client-metadata";
const VERIFIER: &str = "a-pkce-verifier-that-is-long-enough-to-be-valid-0123456789";

/// The documents the "internet" serves, and how many times each was fetched.
#[derive(Default)]
struct Docs {
    bodies: Mutex<HashMap<String, Result<String, String>>>,
    fetches: AtomicUsize,
}

impl Docs {
    fn serve(&self, url: &str, body: Result<Value, &str>) {
        self.bodies.lock().unwrap().insert(url.into(), body.map(|v| v.to_string()).map_err(str::to_string));
    }
}

struct SharedDocs(Arc<Docs>);

#[async_trait]
impl Documents for SharedDocs {
    async fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        self.0.fetches.fetch_add(1, Ordering::SeqCst);
        match self.0.bodies.lock().unwrap().get(url) {
            Some(Ok(b)) => Ok(b.clone().into_bytes()),
            Some(Err(e)) => Err(e.clone()),
            None => Err("404".into()),
        }
    }
}

/// A test app: the signed-in person is the `x-user` header, `x-new` marks an account made just now, and the form's
/// CSRF token is `csrf=ok`.
struct TestApp;

#[async_trait]
impl AuthorizeApp for TestApp {
    async fn viewer(&self, parts: &mut Parts) -> Option<Viewer> {
        let subject = parts.headers.get("x-user")?.to_str().ok()?.to_string();
        Some(Viewer { subject, just_signed_up: parts.headers.contains_key("x-new") })
    }

    async fn sign_in(&self, _parts: &mut Parts, return_to: String, client: &oauth_provider::Client) -> Response {
        let to = format!("/sign-in?app={}&return_to={}", url_encode(&client.name), url_encode(&return_to));
        (StatusCode::SEE_OTHER, [(header::LOCATION, to)]).into_response()
    }

    #[allow(deprecated)]
    async fn consent_page(&self, _parts: &mut Parts, page: ConsentPage) -> Response {
        axum::Json(json!({
            "app": page.client.name,
            "verified": page.screen.verified(),
            "about": page.about,
            "warning": page.warning,
            "scopes": page.scopes,
            "just_signed_up": page.viewer.just_signed_up,
            "hidden": page.hidden,
            "form_action": page.form_action,
        }))
        .into_response()
    }

    async fn error_page(&self, _parts: &mut Parts, status: StatusCode, message: &str) -> Response {
        (status, message.to_string()).into_response()
    }

    async fn decision(&self, parts: &mut Parts, form: &HashMap<String, String>) -> Decision {
        if form.get("csrf").map(String::as_str) != Some("ok") {
            return Decision::Respond((StatusCode::FORBIDDEN, "bad csrf").into_response());
        }
        let Some(viewer) = self.viewer(parts).await else {
            return Decision::Respond((StatusCode::SEE_OTHER, [(header::LOCATION, "/sign-in")]).into_response());
        };
        match form.get("decision").map(String::as_str) {
            Some("approve") => Decision::Approve {
                subject: viewer.subject,
                scopes: form.get("grant").map(|g| g.split(' ').map(str::to_string).collect()),
            },
            _ => Decision::Deny,
        }
    }
}

fn url_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn form(pairs: &[(&str, &str)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        s.append_pair(k, v);
    }
    s.finish()
}

struct World {
    router: Router,
    docs: Arc<Docs>,
    clock: Arc<Mutex<DateTime<Utc>>>,
    provider: Arc<Provider<MemoryStorage>>,
}

impl World {
    fn new() -> Self {
        let docs = Arc::new(Docs::default());
        let clock = Arc::new(Mutex::new(Utc.with_ymd_and_hms(2026, 3, 1, 9, 0, 0).single().unwrap()));
        let c = clock.clone();
        let config = Config::new(ISSUER, "https://app.example.com/oauth/authorize", RESOURCE)
            .with_scopes(&["mcp", "admin"])
            .with_known_clients([KnownClient::new(
                CLAUDE,
                "Claude",
                &["https://claude.ai/api/mcp/auth_callback"],
                true,
            )])
            .with_service_name("Example")
            .with_introspection(&digest("rs-secret"), &[RESOURCE]);
        let provider = Arc::new(
            Provider::new(config, MemoryStorage::new())
                .expect("a valid config")
                .with_documents(SharedDocs(docs.clone()))
                .with_clock(Arc::new(move || *c.lock().unwrap())),
        );
        let verifier: Arc<dyn Verify> = Arc::new(ResourceVerifier::new(provider.clone(), RESOURCE));
        let mcp = Router::new()
            .route(
                "/mcp",
                get(|Authorized(v): Authorized| async move {
                    axum::Json(json!({"subject": v.subject, "scopes": v.scopes}))
                }),
            )
            .layer(axum::middleware::from_fn_with_state(verifier, require_bearer));
        let router = Router::new()
            .merge(endpoints(provider.clone()))
            .merge(authorize(provider.clone(), Arc::new(TestApp)))
            .merge(mcp);
        Self { router, docs, clock, provider }
    }

    fn advance(&self, d: Duration) {
        let mut t = self.clock.lock().unwrap();
        *t += d;
    }

    async fn send(&self, req: Request<Body>) -> (StatusCode, axum::http::HeaderMap, String) {
        let res = self.router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let body = axum::body::to_bytes(res.into_body(), 1 << 20).await.unwrap();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }

    async fn get(&self, uri: &str, user: Option<&str>) -> (StatusCode, axum::http::HeaderMap, String) {
        let mut b = Request::get(uri);
        if let Some(u) = user {
            b = b.header("x-user", u);
        }
        self.send(b.body(Body::empty()).unwrap()).await
    }

    async fn json(&self, uri: &str) -> Value {
        let (status, _, body) = self.get(uri, None).await;
        assert_eq!(status, StatusCode::OK, "{uri}: {body}");
        serde_json::from_str(&body).unwrap()
    }

    async fn post_form(
        &self,
        uri: &str,
        body: String,
        auth: Option<String>,
    ) -> (StatusCode, axum::http::HeaderMap, Value) {
        let mut b = Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a);
        }
        let (s, h, body) = self.send(b.body(Body::from(body)).unwrap()).await;
        (s, h, serde_json::from_str(&body).unwrap_or(Value::String(body)))
    }

    async fn register(&self, body: Value) -> Value {
        let req = Request::post("/oauth/register")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let (status, _, body) = self.send(req).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        serde_json::from_str(&body).unwrap()
    }

    async fn mcp(&self, token: &str) -> (StatusCode, axum::http::HeaderMap, String) {
        let req =
            Request::get("/mcp").header(header::AUTHORIZATION, format!("Bearer {token}")).body(Body::empty()).unwrap();
        self.send(req).await
    }

    /// Approves an authorization request as `user` and returns the redirect's query.
    async fn approve(&self, params: &[(&str, &str)], user: &str) -> HashMap<String, String> {
        let mut pairs = params.to_vec();
        pairs.extend([("csrf", "ok"), ("decision", "approve")]);
        let req = Request::post("/oauth/authorize")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("x-user", user)
            .body(Body::from(form(&pairs)))
            .unwrap();
        let (status, headers, body) = self.send(req).await;
        assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        query_of(headers[header::LOCATION].to_str().unwrap())
    }

    async fn exchange(&self, client_id: &str, code: &str, redirect_uri: &str) -> (StatusCode, Value) {
        let body = form(&[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("code_verifier", VERIFIER),
            ("redirect_uri", redirect_uri),
            ("resource", RESOURCE),
        ]);
        let (s, _, v) = self.post_form("/oauth/token", body, None).await;
        (s, v)
    }

    async fn refresh(&self, client_id: &str, refresh: &str) -> (StatusCode, Value) {
        let body = form(&[("grant_type", "refresh_token"), ("client_id", client_id), ("refresh_token", refresh)]);
        let (s, _, v) = self.post_form("/oauth/token", body, None).await;
        (s, v)
    }
}

fn query_of(url: &str) -> HashMap<String, String> {
    let u = url::Url::parse(url).unwrap();
    u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect()
}

fn auth_params<'a>(client_id: &'a str, redirect_uri: &'a str, challenge: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("state", "st-123"),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("resource", RESOURCE),
        ("scope", "mcp offline_access"),
    ]
}

fn authorize_uri(params: &[(&str, &str)]) -> String {
    format!("/oauth/authorize?{}", form(params))
}

#[tokio::test]
async fn the_metadata_and_the_401_point_clients_at_the_server() {
    let w = World::new();
    let m = w.json("/.well-known/oauth-authorization-server").await;
    assert_eq!(m["issuer"], ISSUER);
    assert_eq!(m["authorization_endpoint"], "https://app.example.com/oauth/authorize");
    assert_eq!(m["token_endpoint"], "https://mcp.example.com/oauth/token");
    assert_eq!(m["registration_endpoint"], "https://mcp.example.com/oauth/register");
    assert_eq!(m["introspection_endpoint"], "https://mcp.example.com/oauth/introspect");
    assert_eq!(m["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(m["authorization_response_iss_parameter_supported"], true);
    assert_eq!(m["client_id_metadata_document_supported"], true);
    assert_eq!(m["scopes_supported"], json!(["mcp", "admin", "offline_access"]));

    for path in ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"] {
        let r = w.json(path).await;
        assert_eq!(r["resource"], RESOURCE, "{path}");
        assert_eq!(r["authorization_servers"], json!([ISSUER]));
        assert_eq!(r["resource_name"], "Example");
    }

    let (status, headers, _) = w.get("/mcp", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers[header::WWW_AUTHENTICATE],
        "Bearer resource_metadata=\"https://mcp.example.com/.well-known/oauth-protected-resource/mcp\", scope=\"mcp admin\""
    );
    let (status, headers, body) = w.mcp("oat_nope").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers[header::WWW_AUTHENTICATE].to_str().unwrap().contains("error=\"invalid_token\""));
    assert!(body.contains("invalid_token"), "{body}");

    let req = Request::options("/oauth/token").body(Body::empty()).unwrap();
    let (status, headers, _) = w.send(req).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(headers[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
}

#[tokio::test]
async fn the_full_flow_registration_consent_tokens_refresh_reuse_and_revocation() {
    let w = World::new();
    let reg = w
        .register(json!({"client_name": "Cursor", "redirect_uris": ["cursor://anysphere/cb"], "token_endpoint_auth_method": "none"}))
        .await;
    let client_id = reg["client_id"].as_str().unwrap().to_string();
    assert!(reg.get("client_secret").is_none(), "a public client gets no secret");
    let redirect = "cursor://anysphere/cb";
    let challenge = pkce_challenge(VERIFIER);
    let params = auth_params(&client_id, redirect, &challenge);

    // Not signed in: off to sign in (or sign up), naming the app, and back to this request.
    let (status, headers, _) = w.get(&authorize_uri(&params), None).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let to = headers[header::LOCATION].to_str().unwrap();
    let q: HashMap<String, String> =
        url::form_urlencoded::parse(to.split_once('?').unwrap().1.as_bytes()).into_owned().collect();
    assert_eq!(q["app"], "Cursor");
    assert!(q["return_to"].starts_with("/oauth/authorize?response_type=code&client_id="), "{}", q["return_to"]);

    // Signed in: the consent page, with what to say and what to post back.
    let req = Request::get(authorize_uri(&params))
        .header("x-user", "user-1")
        .header("x-new", "1")
        .body(Body::empty())
        .unwrap();
    let (status, headers, body) = w.send(req).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
    assert_eq!(headers[header::REFERRER_POLICY], "same-origin");
    let page: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(page["verified"], false);
    assert_eq!(page["just_signed_up"], true);
    assert_eq!(page["scopes"], json!(["mcp"]), "offline_access is implied");
    assert_eq!(page["form_action"], "cursor:");
    assert_eq!(
        page["about"],
        "Example hasn't reviewed this app: it named itself when it registered. Approving or cancelling opens the app \
         that handles cursor: links."
    );
    assert!(page["warning"].as_str().unwrap().starts_with("Approve only if you started"));

    // A form without the CSRF token is refused by the app.
    let req = Request::post("/oauth/authorize")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("x-user", "user-1")
        .body(Body::from(form(&[&params[..], &[("decision", "approve")]].concat())))
        .unwrap();
    assert_eq!(w.send(req).await.0, StatusCode::FORBIDDEN);

    // Approve: back to the app with the code, state and iss.
    let back = w.approve(&params, "user-1").await;
    assert_eq!(back["state"], "st-123");
    assert_eq!(back["iss"], ISSUER);
    let code = back["code"].clone();

    let (status, t) = w.exchange(&client_id, &code, redirect).await;
    assert_eq!(status, StatusCode::OK, "{t}");
    assert_eq!(t["token_type"], "Bearer");
    assert_eq!(t["expires_in"], 3600);
    assert_eq!(t["scope"], "mcp");
    let access = t["access_token"].as_str().unwrap().to_string();
    let refresh = t["refresh_token"].as_str().unwrap().to_string();
    assert!(access.starts_with("oat_") && refresh.starts_with("ort_"));

    let (status, _, body) = w.mcp(&access).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!({"subject": "user-1", "scopes": ["mcp"]}));
    assert_eq!(w.mcp(&refresh).await.0, StatusCode::UNAUTHORIZED, "a refresh token isn't an access token");

    // The code works once; the second try revokes what it got.
    let (status, e) = w.exchange(&client_id, &code, redirect).await;
    assert_eq!((status, e["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));
    assert_eq!(w.mcp(&access).await.0, StatusCode::UNAUTHORIZED, "a replayed code revokes its tokens");

    // A new connection, then refreshes: each rotates, and reusing an old refresh token ends the connection.
    let back = w.approve(&params, "user-1").await;
    let (_, t) = w.exchange(&client_id, &back["code"], redirect).await;
    let (a1, r1) = (t["access_token"].as_str().unwrap().to_string(), t["refresh_token"].as_str().unwrap().to_string());
    let (status, t2) = w.refresh(&client_id, &r1).await;
    assert_eq!(status, StatusCode::OK, "{t2}");
    let (a2, r2) =
        (t2["access_token"].as_str().unwrap().to_string(), t2["refresh_token"].as_str().unwrap().to_string());
    assert_ne!(r1, r2);
    assert_eq!(w.mcp(&a1).await.0, StatusCode::UNAUTHORIZED, "rotating revokes the old access token");
    assert_eq!(w.mcp(&a2).await.0, StatusCode::OK);
    let (status, e) = w.refresh(&client_id, &r1).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(e["error_description"].as_str().unwrap().contains("already used"), "{e}");
    assert_eq!(w.mcp(&a2).await.0, StatusCode::UNAUTHORIZED, "reuse revokes the whole family");
    assert_eq!(w.refresh(&client_id, &r2).await.0, StatusCode::BAD_REQUEST);

    // Revocation (RFC 7009) ends a connection; anything else still answers 200.
    let back = w.approve(&params, "user-1").await;
    let (_, t) = w.exchange(&client_id, &back["code"], redirect).await;
    let a3 = t["access_token"].as_str().unwrap().to_string();
    let r3 = t["refresh_token"].as_str().unwrap().to_string();
    let (status, _, _) = w.post_form("/oauth/revoke", form(&[("client_id", &client_id), ("token", &r3)]), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(w.mcp(&a3).await.0, StatusCode::UNAUTHORIZED);
    let (status, _, _) =
        w.post_form("/oauth/revoke", form(&[("client_id", &client_id), ("token", "nope")]), None).await;
    assert_eq!(status, StatusCode::OK);

    // The person's connected apps.
    let back = w.approve(&params, "user-1").await;
    w.exchange(&client_id, &back["code"], redirect).await;
    let conns = w.provider.storage_connections("user-1").await;
    assert_eq!(conns, vec!["Cursor".to_string()]);
}

trait Connections {
    async fn storage_connections(&self, subject: &str) -> Vec<String>;
}

impl Connections for Provider<MemoryStorage> {
    async fn storage_connections(&self, subject: &str) -> Vec<String> {
        use oauth_provider::Storage;
        self.storage().connections(subject, self.now()).await.unwrap().into_iter().map(|c| c.name).collect()
    }
}

#[tokio::test]
async fn client_metadata_documents_are_fetched_cached_and_named_with_care() {
    let w = World::new();
    let challenge = pkce_challenge(VERIFIER);
    let id = "https://agent.example.dev/client.json";
    w.docs.serve(
        id,
        Ok(json!({"client_id": id, "client_name": "Research agent", "redirect_uris": ["http://127.0.0.1/cb"]})),
    );
    let params = auth_params(id, "http://127.0.0.1:5555/cb", &challenge);
    let (status, _, body) = w.get(&authorize_uri(&params), Some("user-1")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(page["app"], "Research agent");
    assert!(page["about"].as_str().unwrap().contains("come from agent.example.dev"), "{page}");
    assert_eq!(w.docs.fetches.load(Ordering::SeqCst), 1);
    w.get(&authorize_uri(&params), Some("user-1")).await;
    assert_eq!(w.docs.fetches.load(Ordering::SeqCst), 1, "fetched once a day");
    w.advance(Duration::hours(25));
    w.get(&authorize_uri(&params), Some("user-1")).await;
    assert_eq!(w.docs.fetches.load(Ordering::SeqCst), 2, "fetched again after a day");

    // The whole flow works with a document's client.
    let back = w.approve(&params, "user-1").await;
    let (status, t) = w.exchange(id, &back["code"], "http://127.0.0.1:5555/cb").await;
    assert_eq!(status, StatusCode::OK, "{t}");

    // A lookalike of a known app gets the strong warning.
    let evil = "https://claude.example.dev/client.json";
    w.docs.serve(
        evil,
        Ok(json!({"client_id": evil, "client_name": "Claude", "redirect_uris": ["https://claude.example.dev/cb"]})),
    );
    let (_, _, body) =
        w.get(&authorize_uri(&auth_params(evil, "https://claude.example.dev/cb", &challenge)), Some("u")).await;
    let page: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(page["verified"], false);
    assert!(
        page["warning"].as_str().unwrap().starts_with("This app is named like Claude, but it isn't Claude."),
        "{page}"
    );

    // A known app whose document is down uses its configured copy, and is verified.
    w.docs.serve(CLAUDE, Err("timeout"));
    let (status, _, body) = w
        .get(&authorize_uri(&auth_params(CLAUDE, "https://claude.ai/api/mcp/auth_callback", &challenge)), Some("u"))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let page: Value = serde_json::from_str(&body).unwrap();
    assert_eq!((page["verified"].as_bool(), page["warning"].is_null()), (Some(true), true), "{page}");

    // An unknown app whose document is down gets an error page, and isn't fetched again for a while.
    let down = "https://down.example.dev/client.json";
    let before = w.docs.fetches.load(Ordering::SeqCst);
    let (status, _, body) =
        w.get(&authorize_uri(&auth_params(down, "https://down.example.dev/cb", &challenge)), Some("u")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("couldn't load the app's client metadata"), "{body}");
    w.get(&authorize_uri(&auth_params(down, "https://down.example.dev/cb", &challenge)), Some("u")).await;
    assert_eq!(w.docs.fetches.load(Ordering::SeqCst), before + 1, "not fetched again within the retry window");

    // A document naming another client_id is refused.
    let liar = "https://liar.example.dev/client.json";
    w.docs.serve(
        liar,
        Ok(json!({"client_id": CLAUDE, "client_name": "Liar", "redirect_uris": ["https://liar.example.dev/cb"]})),
    );
    let (status, _, body) =
        w.get(&authorize_uri(&auth_params(liar, "https://liar.example.dev/cb", &challenge)), Some("u")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("different client_id"), "{body}");
}

#[tokio::test]
async fn a_bad_request_gets_an_error_page_never_a_redirect_and_cancel_goes_back() {
    let w = World::new();
    let reg = w.register(json!({"client_name": "App", "redirect_uris": ["https://app.example/cb"], "token_endpoint_auth_method": "none"})).await;
    let id = reg["client_id"].as_str().unwrap().to_string();
    let challenge = pkce_challenge(VERIFIER);
    let page = |params: Vec<(&str, &str)>| {
        let uri = authorize_uri(&params);
        let w = &w;
        async move { w.get(&uri, Some("user-1")).await }
    };
    let cases: Vec<(Vec<(&str, &str)>, &str)> = vec![
        (auth_params("unknown-client", "https://app.example/cb", &challenge), "doesn't know this app"),
        (auth_params(&id, "https://evil.example/cb", &challenge), "didn't register"),
        (
            auth_params(&id, "https://app.example/cb", &challenge)
                .into_iter()
                .filter(|(k, _)| *k != "code_challenge_method")
                .collect(),
            "no PKCE challenge",
        ),
        (
            auth_params(&id, "https://app.example/cb", &challenge)
                .into_iter()
                .map(|(k, v)| if k == "code_challenge" { (k, "short") } else { (k, v) })
                .collect(),
            "isn't an S256 challenge",
        ),
        (
            auth_params(&id, "https://app.example/cb", &challenge)
                .into_iter()
                .map(|(k, v)| if k == "resource" { (k, "https://evil.example/mcp") } else { (k, v) })
                .collect(),
            "another server",
        ),
        (
            auth_params(&id, "https://app.example/cb", &challenge)
                .into_iter()
                .map(|(k, v)| if k == "scope" { (k, "mcp delete_everything") } else { (k, v) })
                .collect(),
            "doesn't offer (delete_everything)",
        ),
        (
            auth_params(&id, "https://app.example/cb", &challenge)
                .into_iter()
                .map(|(k, v)| if k == "response_type" { (k, "token") } else { (k, v) })
                .collect(),
            "response_type must be code",
        ),
    ];
    for (params, says) in cases {
        let (status, headers, body) = page(params).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{says}: {body}");
        assert!(headers.get(header::LOCATION).is_none(), "{says}: never a redirect");
        assert!(body.contains(says), "{says}: {body}");
    }
    let (status, _, body) = w
        .get(
            &format!("{}&state=again", authorize_uri(&auth_params(&id, "https://app.example/cb", &challenge))),
            Some("u"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("more than once"), "{body}");

    // Cancel goes back to the app with access_denied, state and iss.
    let mut pairs = auth_params(&id, "https://app.example/cb", &challenge);
    pairs.extend([("csrf", "ok"), ("decision", "deny")]);
    let req = Request::post("/oauth/authorize")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header("x-user", "user-1")
        .body(Body::from(form(&pairs)))
        .unwrap();
    let (status, headers, _) = w.send(req).await;
    assert_eq!(status, StatusCode::SEE_OTHER);
    let q = query_of(headers[header::LOCATION].to_str().unwrap());
    assert_eq!((q["error"].as_str(), q["state"].as_str(), q["iss"].as_str()), ("access_denied", "st-123", ISSUER));
}

#[tokio::test]
async fn token_requests_are_checked() {
    let w = World::new();
    let reg = w.register(json!({"client_name": "Server app", "redirect_uris": ["https://app.example/cb"]})).await;
    let id = reg["client_id"].as_str().unwrap().to_string();
    let secret = reg["client_secret"].as_str().expect("a confidential client gets a secret").to_string();
    assert!(secret.starts_with("ocs_"));
    let challenge = pkce_challenge(VERIFIER);
    let params = auth_params(&id, "https://app.example/cb", &challenge);

    // A confidential client must authenticate.
    let back = w.approve(&params, "user-1").await;
    let (status, headers, e) = w
        .post_form(
            "/oauth/token",
            form(&[
                ("grant_type", "authorization_code"),
                ("client_id", &id),
                ("code", &back["code"]),
                ("code_verifier", VERIFIER),
            ]),
            None,
        )
        .await;
    assert_eq!((status, e["error"].as_str()), (StatusCode::UNAUTHORIZED, Some("invalid_client")));
    assert!(headers[header::WWW_AUTHENTICATE].to_str().unwrap().starts_with("Basic"));

    let basic = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}")));
    let back = w.approve(&params, "user-1").await;
    let (status, _, t) = w
        .post_form(
            "/oauth/token",
            form(&[("grant_type", "authorization_code"), ("code", &back["code"]), ("code_verifier", VERIFIER)]),
            Some(basic.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{t}");

    // A wrong verifier, an expired code, the wrong redirect or resource, a JSON body, an unknown grant.
    let back = w.approve(&params, "user-1").await;
    let (status, _, e) = w
        .post_form(
            "/oauth/token",
            form(&[("grant_type", "authorization_code"), ("code", &back["code"]), ("code_verifier", &"x".repeat(43))]),
            Some(basic.clone()),
        )
        .await;
    assert_eq!((status, e["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_grant")));
    // A failed check spends nothing: the same code still works with the right verifier.
    let (status, _, t) = w
        .post_form(
            "/oauth/token",
            form(&[("grant_type", "authorization_code"), ("code", &back["code"]), ("code_verifier", VERIFIER)]),
            Some(basic.clone()),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{t}");

    let back = w.approve(&params, "user-1").await;
    w.advance(Duration::minutes(11));
    let (_, _, e) = w
        .post_form(
            "/oauth/token",
            form(&[("grant_type", "authorization_code"), ("code", &back["code"]), ("code_verifier", VERIFIER)]),
            Some(basic.clone()),
        )
        .await;
    assert!(e["error_description"].as_str().unwrap().contains("unknown or expired"), "{e}");

    let back = w.approve(&params, "user-1").await;
    let (_, _, e) = w
        .post_form(
            "/oauth/token",
            form(&[
                ("grant_type", "authorization_code"),
                ("code", &back["code"]),
                ("code_verifier", VERIFIER),
                ("resource", "https://other.example/mcp"),
            ]),
            Some(basic.clone()),
        )
        .await;
    assert_eq!(e["error"], "invalid_target");

    let req =
        Request::post("/oauth/token").header(header::CONTENT_TYPE, "application/json").body(Body::from("{}")).unwrap();
    let (status, _, body) = w.send(req).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("x-www-form-urlencoded"), "{body}");
    let (_, _, e) = w.post_form("/oauth/token", form(&[("grant_type", "password")]), Some(basic)).await;
    assert_eq!(e["error"], "unsupported_grant_type");
}

#[tokio::test]
async fn tokens_expire_work_only_on_their_resource_and_introspect() {
    let w = World::new();
    let reg = w.register(json!({"client_name": "App", "redirect_uris": ["https://app.example/cb"], "token_endpoint_auth_method": "none"})).await;
    let id = reg["client_id"].as_str().unwrap().to_string();
    let challenge = pkce_challenge(VERIFIER);
    let back = w.approve(&auth_params(&id, "https://app.example/cb", &challenge), "user-9").await;
    let (_, t) = w.exchange(&id, &back["code"], "https://app.example/cb").await;
    let access = t["access_token"].as_str().unwrap().to_string();
    let refresh = t["refresh_token"].as_str().unwrap().to_string();

    let other = ResourceVerifier::new(w.provider.clone(), "https://other.example.com/api");
    let refusal = other.verify(Some(&access)).await.unwrap_err();
    assert!(
        matches!(refusal, oauth_provider::Refusal::Invalid(ref why) if why.contains("another server")),
        "{refusal:?}"
    );

    // Introspection needs a resource server's secret.
    let (status, _, _) = w.post_form("/oauth/introspect", form(&[("token", &access)]), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let rs = Some("Bearer rs-secret".to_string());
    let (status, _, i) = w.post_form("/oauth/introspect", form(&[("token", &access)]), rs.clone()).await;
    assert_eq!(status, StatusCode::OK, "{i}");
    assert_eq!(
        (i["active"].as_bool(), i["sub"].as_str(), i["aud"].as_str()),
        (Some(true), Some("user-9"), Some(RESOURCE))
    );
    assert_eq!(i["client_id"], id);
    let (_, _, i) = w.post_form("/oauth/introspect", form(&[("token", &refresh)]), rs.clone()).await;
    assert_eq!(i, json!({"active": false}), "refresh tokens aren't introspected");

    w.advance(Duration::minutes(61));
    assert_eq!(w.mcp(&access).await.0, StatusCode::UNAUTHORIZED, "an access token lasts an hour");
    let (_, _, i) = w.post_form("/oauth/introspect", form(&[("token", &access)]), rs).await;
    assert_eq!(i, json!({"active": false}));
    let (status, t) = w.refresh(&id, &refresh).await;
    assert_eq!(status, StatusCode::OK, "the refresh token still works: {t}");
}

#[tokio::test]
async fn a_refused_refresh_spends_nothing_and_scopes_and_introspection_are_scoped() {
    let w = World::new();
    let reg = w
        .register(json!({"client_name": "App", "redirect_uris": ["https://app.example/cb", "http://127.0.0.1/cb"],
            "token_endpoint_auth_method": "none"}))
        .await;
    let id = reg["client_id"].as_str().unwrap().to_string();
    let challenge = pkce_challenge(VERIFIER);
    let back = w.approve(&auth_params(&id, "https://app.example/cb", &challenge), "user-1").await;

    // With two registered redirect URIs, the token request must say which one it used.
    let body = form(&[
        ("grant_type", "authorization_code"),
        ("client_id", &id),
        ("code", &back["code"]),
        ("code_verifier", VERIFIER),
    ]);
    let (status, _, e) = w.post_form("/oauth/token", body, None).await;
    assert_eq!((status, e["error"].as_str()), (StatusCode::BAD_REQUEST, Some("invalid_request")), "{e}");
    let (status, t) = w.exchange(&id, &back["code"], "https://app.example/cb").await;
    assert_eq!(status, StatusCode::OK, "{t}");
    let access = t["access_token"].as_str().unwrap().to_string();
    let refresh = t["refresh_token"].as_str().unwrap().to_string();

    // A refresh with the wrong resource, or from another client, is refused and leaves the connection alone.
    let body = form(&[
        ("grant_type", "refresh_token"),
        ("client_id", &id),
        ("refresh_token", &refresh),
        ("resource", "https://other.example/mcp"),
    ]);
    let (_, _, e) = w.post_form("/oauth/token", body, None).await;
    assert_eq!(e["error"], "invalid_target");
    let other = w.register(json!({"client_name": "Other", "redirect_uris": ["https://o.example/cb"], "token_endpoint_auth_method": "none"})).await;
    let (status, _) = w.refresh(other["client_id"].as_str().unwrap(), &refresh).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(w.mcp(&access).await.0, StatusCode::OK, "the access token still works");
    let (status, t) = w.refresh(&id, &refresh).await;
    assert_eq!(status, StatusCode::OK, "and the refresh token still refreshes: {t}");
    let access = t["access_token"].as_str().unwrap().to_string();

    // A route that needs a scope the token lacks gets a 403 naming it.
    let verifier = ResourceVerifier::new(w.provider.clone(), RESOURCE);
    let grant = verifier.verify(Some(&access)).await.unwrap();
    assert!(grant.require(&["mcp"]).is_ok());
    let refusal = grant.require(&["mcp", "admin"]).unwrap_err();
    let res = oauth_provider_axum::refused(&verifier, &refusal);
    assert_eq!(res.status(), StatusCode::FORBIDDEN);
    let www = res.headers()[header::WWW_AUTHENTICATE].to_str().unwrap().to_string();
    assert!(www.contains("error=\"insufficient_scope\"") && www.contains("scope=\"mcp admin\""), "{www}");

    // Introspection answers only for the caller's resources.
    let w2 = {
        let config = Config::new(ISSUER, "https://app.example.com/oauth/authorize", RESOURCE)
            .with_resource("https://api.example.com/")
            .with_introspection(&digest("api-only"), &["https://api.example.com/"]);
        Arc::new(Provider::new(config, MemoryStorage::new()).unwrap())
    };
    let reg = w2
        .register(br#"{"redirect_uris": ["https://app.example/cb"], "token_endpoint_auth_method": "none"}"#)
        .await
        .unwrap();
    let cid = reg["client_id"].as_str().unwrap();
    let q = format!("response_type=code&client_id={cid}&code_challenge={challenge}&code_challenge_method=S256");
    let req = w2.authorization(&oauth_provider::parse_params(&q).unwrap()).await.unwrap();
    let to = w2.approve(&req, "user-1", &req.scopes).await.unwrap();
    let code = query_of(&to)["code"].clone();
    let body = format!("grant_type=authorization_code&client_id={cid}&code={code}&code_verifier={VERIFIER}");
    let mcp_token =
        w2.token(body.as_bytes(), Some("application/x-www-form-urlencoded"), None).await.unwrap().access_token;
    let i = w2
        .introspect(
            format!("token={mcp_token}").as_bytes(),
            Some("application/x-www-form-urlencoded"),
            Some("Bearer api-only"),
        )
        .await
        .unwrap();
    assert_eq!(i, json!({"active": false}), "a token for the MCP resource isn't the API server's business");
}
