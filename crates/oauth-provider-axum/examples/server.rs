//! A whole authorization server and MCP-style resource in one process, with an in-memory store and a demo sign-in
//! that signs everyone in as `demo`. Try it with an MCP client or the MCP Inspector:
//!
//! ```sh
//! cargo run -p oauth-provider-axum --example server
//! # then point a client at http://localhost:3000/mcp
//! ```
//!
//! A real app replaces `DemoPages` with its own sign-in, sign-up, consent page and CSRF check.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use oauth_provider::memory::MemoryStorage;
use oauth_provider::{Client, Config, Provider, ResourceVerifier, Verify};
use oauth_provider_axum::{AuthorizeApp, Authorized, ConsentPage, Decision, Viewer};

const ORIGIN: &str = "http://localhost:3000";

struct DemoPages;

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

#[async_trait]
impl AuthorizeApp for DemoPages {
    async fn viewer(&self, _parts: &mut Parts) -> Option<Viewer> {
        Some(Viewer { subject: "demo".into(), just_signed_up: false })
    }

    async fn sign_in(&self, _parts: &mut Parts, _return_to: String, _client: &Client) -> Response {
        (StatusCode::UNAUTHORIZED, "Everyone is signed in as demo in this example.").into_response()
    }

    async fn consent_page(&self, _parts: &mut Parts, page: ConsentPage) -> Response {
        let hidden: String = page
            .hidden
            .iter()
            .map(|(k, v)| format!(r#"<input type="hidden" name="{}" value="{}">"#, escape(k), escape(v)))
            .collect();
        let warning = page.warning.map(|w| format!("<p><strong>{}</strong></p>", escape(&w))).unwrap_or_default();
        Html(format!(
            r#"<!doctype html><title>Connect {name}</title><h1>Connect {name}</h1><p>{about}</p>{warning}
            <form method="post">{hidden}<input type="hidden" name="csrf" value="demo">
            <button name="decision" value="approve">Approve</button>
            <button name="decision" value="deny">Cancel</button></form>"#,
            name = escape(&page.client.name),
            about = escape(&page.about),
        ))
        .into_response()
    }

    async fn error_page(&self, _parts: &mut Parts, status: StatusCode, message: &str) -> Response {
        (status, Html(format!("<!doctype html><h1>Can't connect</h1><p>{}</p>", escape(message)))).into_response()
    }

    async fn decision(&self, _parts: &mut Parts, form: &HashMap<String, String>) -> Decision {
        // A real app checks a CSRF token tied to the session here.
        if form.get("csrf").map(String::as_str) != Some("demo") {
            return Decision::Respond((StatusCode::FORBIDDEN, "That form is too old.").into_response());
        }
        match form.get("decision").map(String::as_str) {
            Some("approve") => Decision::Approve { subject: "demo".into(), scopes: None },
            _ => Decision::Deny,
        }
    }
}

#[tokio::main]
async fn main() {
    let resource = format!("{ORIGIN}/mcp");
    let config = Config::new(ORIGIN, &format!("{ORIGIN}/oauth/authorize"), &resource).with_service_name("Demo");
    let provider = Arc::new(Provider::new(config, MemoryStorage::new()).expect("a valid config"));
    let verifier: Arc<dyn Verify> = Arc::new(ResourceVerifier::new(provider.clone(), &resource));
    let mcp = Router::new()
        .route(
            "/mcp",
            get(|Authorized(v): Authorized| async move { format!("Hello, {}. Scopes: {:?}\n", v.subject, v.scopes) }),
        )
        .layer(axum::middleware::from_fn_with_state(verifier, oauth_provider_axum::require_bearer));
    let app = Router::new()
        .merge(oauth_provider_axum::endpoints(provider.clone()))
        .merge(oauth_provider_axum::authorize(provider, Arc::new(DemoPages)))
        .merge(mcp);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await.expect("port 3000 is free");
    println!("Listening on {ORIGIN}. The protected resource is {ORIGIN}/mcp.");
    axum::serve(listener, app).await.expect("server");
}
