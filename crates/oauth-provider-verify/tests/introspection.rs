//! An `Introspector` against a real authorization server on localhost.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use oauth_provider::memory::MemoryStorage;
use oauth_provider::token::{digest, pkce_challenge};
use oauth_provider::{Config, Provider, Refusal, Verify, parse_params};
use oauth_provider_verify::Introspector;

const VERIFIER: &str = "a-pkce-verifier-that-is-long-enough-to-be-valid-0123456789";

/// Starts an authorization server for `resource` and returns it with its introspection endpoint.
async fn server(resource: &str) -> (Arc<Provider<MemoryStorage>>, String) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let config = Config::new(&origin, &format!("{origin}/oauth/authorize"), resource)
        .with_introspection(&digest("rs-secret"), &[resource]);
    let provider = Arc::new(Provider::new(config, MemoryStorage::new()).expect("a valid config"));
    let app = oauth_provider_axum::endpoints(provider.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (provider, format!("{origin}/oauth/introspect"))
}

/// Connects an app for `user` and returns its access token.
async fn connect(p: &Provider<MemoryStorage>, user: &str) -> String {
    let reg = p
        .register(br#"{"client_name": "App", "redirect_uris": ["https://app.example/cb"], "token_endpoint_auth_method": "none"}"#)
        .await
        .unwrap();
    let client_id = reg["client_id"].as_str().unwrap();
    let challenge = pkce_challenge(VERIFIER);
    let query = format!(
        "response_type=code&client_id={client_id}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_challenge={challenge}&code_challenge_method=S256"
    );
    let req = p.authorization(&parse_params(&query).unwrap()).await.unwrap();
    let to = p.approve(&req, user, &req.scopes).await.unwrap();
    let code: HashMap<String, String> = url_query(&to);
    let body =
        format!("grant_type=authorization_code&client_id={client_id}&code={}&code_verifier={VERIFIER}", code["code"]);
    p.token(body.as_bytes(), Some("application/x-www-form-urlencoded"), None).await.unwrap().access_token
}

fn url_query(url: &str) -> HashMap<String, String> {
    let q = url.split_once('?').unwrap().1;
    q.split('&').filter_map(|kv| kv.split_once('=')).map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

#[tokio::test]
async fn tokens_are_verified_by_introspection_and_cached() {
    let resource = "https://api.example.com/";
    let (p, endpoint) = server(resource).await;
    let token = connect(&p, "user-7").await;

    let fresh = Introspector::new(&endpoint, "rs-secret", resource).unwrap().cache_for(Duration::ZERO);
    let v = fresh.verify(Some(&token)).await.unwrap();
    assert_eq!((v.subject.as_str(), v.scopes.as_slice()), ("user-7", ["mcp".to_string()].as_slice()));
    assert_eq!(v.family_id, None);
    assert_eq!(fresh.verify(None).await.unwrap_err(), Refusal::Missing);
    assert!(matches!(fresh.verify(Some("oat_nope")).await.unwrap_err(), Refusal::Invalid(_)));

    // A token for this server doesn't work on another resource.
    let elsewhere = Introspector::new(&endpoint, "rs-secret", "https://other.example.com/").unwrap();
    assert!(
        matches!(elsewhere.verify(Some(&token)).await.unwrap_err(), Refusal::Invalid(w) if w.contains("another server"))
    );

    // A cached answer outlives a revocation for up to `cache_for`; an uncached one doesn't.
    let cached = Introspector::new(&endpoint, "rs-secret", resource).unwrap();
    cached.verify(Some(&token)).await.unwrap();
    {
        use oauth_provider::Storage;
        p.storage().disconnect_all("user-7", p.now()).await.unwrap();
    }
    assert!(cached.verify(Some(&token)).await.is_ok(), "cached for 30 seconds");
    assert!(matches!(fresh.verify(Some(&token)).await.unwrap_err(), Refusal::Invalid(_)), "asked again: revoked");
}

#[tokio::test]
async fn a_wrong_secret_or_a_server_that_is_down_refuses_with_unavailable() {
    let resource = "https://api.example.com/";
    let (p, endpoint) = server(resource).await;
    let token = connect(&p, "user-7").await;
    let wrong = Introspector::new(&endpoint, "not-the-secret", resource).unwrap();
    assert!(matches!(wrong.verify(Some(&token)).await.unwrap_err(), Refusal::Unavailable(_)));
    let down = Introspector::new("http://127.0.0.1:9/oauth/introspect", "rs-secret", resource).unwrap();
    assert!(matches!(down.verify(Some(&token)).await.unwrap_err(), Refusal::Unavailable(_)));
    assert!(down.challenge(&Refusal::Missing).contains("https://api.example.com/.well-known/oauth-protected-resource"));
}
