//! The conformance suite for `oauth_provider::Storage`. Run it from your implementation's tests with a function that
//! returns a fresh, empty store for each test:
//!
//! ```ignore
//! #[tokio::test(flavor = "multi_thread")]
//! async fn conforms() {
//!     oauth_provider_storage_tests::run(|| async { MyStorage::empty().await }).await;
//! }
//! ```
//!
//! It checks what the server relies on: that a code or refresh token can only be consumed once even when requests
//! race, that revoking a family reaches every pair in it, that expired and revoked tokens never verify, and that
//! sweeping deletes only what's no use. A failure panics with the test's name.

use std::future::Future;
use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone, Utc};
use oauth_provider::clients::{Client, Registration};
use oauth_provider::storage::{NewCode, NewTokens, Storage};

type BoxFuture<'a> = std::pin::Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

/// A test: a name and what it does with a fresh store.
pub struct Test<S> {
    /// What it checks.
    pub name: &'static str,
    run: fn(Arc<S>) -> BoxFuture<'static>,
}

impl<S> std::fmt::Debug for Test<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

/// Runs every test, each with a fresh store from `make`.
///
/// # Panics
/// When a test fails, naming it.
pub async fn run<S, F, Fut>(make: F)
where
    S: Storage,
    F: Fn() -> Fut,
    Fut: Future<Output = S>,
{
    for test in tests::<S>() {
        let store = Arc::new(make().await);
        let handle = tokio::spawn((test.run)(store));
        if let Err(e) = handle.await {
            panic!("storage conformance test `{}` failed: {e}", test.name);
        }
    }
}

/// Every test, for running them one at a time.
#[must_use]
pub fn tests<S: Storage>() -> Vec<Test<S>> {
    macro_rules! t {
        ($name:ident) => {
            Test { name: stringify!($name), run: |s| Box::pin($name(s)) }
        };
    }
    vec![
        t!(clients_are_stored_and_found),
        t!(a_client_id_can_be_inserted_once),
        t!(upserting_a_client_keeps_when_it_was_made_and_connected),
        t!(codes_are_consumed_once),
        t!(racing_requests_consume_a_code_once),
        t!(only_live_access_tokens_are_found),
        t!(using_an_access_token_is_noted_at_most_once_a_minute),
        t!(rotating_a_refresh_token_reports_reuse),
        t!(racing_requests_rotate_a_refresh_token_once),
        t!(revoking_a_family_reaches_every_pair_in_it),
        t!(a_replayed_code_revokes_the_families_it_started),
        t!(revocation_finds_a_family_only_for_its_client),
        t!(connections_list_live_apps_newest_first),
        t!(disconnecting_ends_tokens_and_unused_codes),
        t!(sweeping_deletes_only_what_is_no_use),
    ]
}

/// A fixed time with whole seconds, which every database stores exactly.
fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, 0).single().expect("a valid time")
}

fn client(id: &str, registration: Registration) -> Client {
    Client {
        client_id: id.to_string(),
        registration,
        name: format!("App {id}"),
        client_uri: Some("https://app.example".into()),
        redirect_uris: vec!["https://app.example/cb".into(), "http://127.0.0.1/cb".into()],
        secret_hash: Some("ab".repeat(32)),
        metadata_fetched_at: None,
        created_at: t0(),
        last_connected_at: None,
    }
}

fn code(hash: &str, client_id: &str, subject: &str) -> NewCode {
    NewCode {
        code_hash: hash.to_string(),
        client_id: client_id.to_string(),
        subject: subject.to_string(),
        redirect_uri: "https://app.example/cb".into(),
        code_challenge: "c".repeat(43),
        resource: "https://mcp.example.com/mcp".into(),
        scope: "mcp org:acme".into(),
        created_at: t0(),
        expires_at: t0() + Duration::minutes(10),
    }
}

fn tokens(n: &str, family: &str, code_hash: Option<&str>, client_id: &str, subject: &str) -> NewTokens {
    NewTokens {
        family_id: family.to_string(),
        code_hash: code_hash.map(str::to_string),
        client_id: client_id.to_string(),
        subject: subject.to_string(),
        access_hash: format!("access-{n}"),
        refresh_hash: format!("refresh-{n}"),
        resource: "https://mcp.example.com/mcp".into(),
        scope: "mcp".into(),
        created_at: t0(),
        access_expires_at: t0() + Duration::hours(1),
        refresh_expires_at: t0() + Duration::days(90),
    }
}

async fn with_clients<S: Storage>(s: &S, ids: &[&str]) {
    for id in ids {
        s.insert_client(&client(id, Registration::Dynamic)).await.expect("insert_client");
    }
}

async fn clients_are_stored_and_found<S: Storage>(s: Arc<S>) {
    let c = client("abc", Registration::Dynamic);
    s.insert_client(&c).await.unwrap();
    assert_eq!(s.client("abc").await.unwrap(), Some(c), "the stored client reads back the same");
    assert_eq!(s.client("nope").await.unwrap(), None);
    let doc = Client {
        secret_hash: None,
        client_uri: None,
        ..client("https://app.example/c.json", Registration::MetadataDocument)
    };
    s.upsert_client(&doc).await.unwrap();
    assert_eq!(s.client("https://app.example/c.json").await.unwrap(), Some(doc));
}

async fn a_client_id_can_be_inserted_once<S: Storage>(s: Arc<S>) {
    let c = client("abc", Registration::Dynamic);
    s.insert_client(&c).await.unwrap();
    assert!(s.insert_client(&c).await.is_err(), "a second insert of the same client_id fails");
}

async fn upserting_a_client_keeps_when_it_was_made_and_connected<S: Storage>(s: Arc<S>) {
    let id = "https://app.example/c.json";
    let first = Client { metadata_fetched_at: Some(t0()), ..client(id, Registration::MetadataDocument) };
    s.upsert_client(&first).await.unwrap();
    s.client_connected(id, t0() + Duration::minutes(5)).await.unwrap();
    let later = Client {
        name: "Renamed".into(),
        redirect_uris: vec!["https://app.example/new".into()],
        created_at: t0() + Duration::days(2),
        metadata_fetched_at: Some(t0() + Duration::days(2)),
        ..first.clone()
    };
    let stored = s.upsert_client(&later).await.unwrap();
    assert_eq!(stored.name, "Renamed");
    assert_eq!(stored.redirect_uris, vec!["https://app.example/new".to_string()]);
    assert_eq!(stored.metadata_fetched_at, Some(t0() + Duration::days(2)));
    assert_eq!(stored.created_at, t0(), "created_at is kept");
    assert_eq!(stored.last_connected_at, Some(t0() + Duration::minutes(5)), "last_connected_at is kept");
    assert_eq!(s.client(id).await.unwrap(), Some(stored));
}

async fn codes_are_consumed_once<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    let c = code("h1", "abc", "user-1");
    s.insert_code(&c).await.unwrap();
    let first = s.consume_code("h1", t0()).await.unwrap().expect("a stored code is found");
    assert!(!first.was_used);
    assert_eq!(
        (first.code.client_id.as_str(), first.code.subject.as_str(), first.code.scope.as_str()),
        ("abc", "user-1", "mcp org:acme")
    );
    assert_eq!(first.code.redirect_uri, c.redirect_uri);
    assert_eq!(first.code.code_challenge, c.code_challenge);
    assert_eq!(first.code.resource, c.resource);
    assert_eq!(first.code.expires_at, c.expires_at);
    assert!(s.consume_code("h1", t0()).await.unwrap().unwrap().was_used, "the second consume reports a replay");
    assert!(s.consume_code("nope", t0()).await.unwrap().is_none());
}

async fn racing_requests_consume_a_code_once<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    s.insert_code(&code("h1", "abc", "user-1")).await.unwrap();
    let mut handles = vec![];
    for _ in 0..8 {
        let s = s.clone();
        handles.push(tokio::spawn(async move { s.consume_code("h1", t0()).await.unwrap().unwrap().was_used }));
    }
    let mut fresh = 0;
    for h in handles {
        if !h.await.unwrap() {
            fresh += 1;
        }
    }
    assert_eq!(fresh, 1, "exactly one of eight racing requests consumes the code");
}

async fn only_live_access_tokens_are_found<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    s.insert_tokens(&tokens("1", "fam-1", None, "abc", "user-1")).await.unwrap();
    let a = s.access("access-1", t0()).await.unwrap().expect("a live token is found");
    assert_eq!((a.subject.as_str(), a.client_id.as_str(), a.family_id.as_str()), ("user-1", "abc", "fam-1"));
    assert_eq!(a.resource, "https://mcp.example.com/mcp");
    assert_eq!(a.expires_at, t0() + Duration::hours(1));
    assert!(s.access("refresh-1", t0()).await.unwrap().is_none(), "a refresh token isn't an access token");
    assert!(s.access("access-1", t0() + Duration::hours(1)).await.unwrap().is_none(), "expired at its expiry");
    s.revoke_family("fam-1", t0()).await.unwrap();
    assert!(s.access("access-1", t0()).await.unwrap().is_none(), "revoked");
}

async fn using_an_access_token_is_noted_at_most_once_a_minute<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    s.insert_tokens(&tokens("1", "fam-1", None, "abc", "user-1")).await.unwrap();
    s.access("access-1", t0() + Duration::seconds(10)).await.unwrap();
    let used = |at| {
        let s = s.clone();
        async move { s.connections("user-1", at).await.unwrap()[0].last_used_at }
    };
    assert_eq!(used(t0()).await, Some(t0() + Duration::seconds(10)));
    s.access("access-1", t0() + Duration::seconds(30)).await.unwrap();
    assert_eq!(used(t0()).await, Some(t0() + Duration::seconds(10)), "not again within a minute");
    s.access("access-1", t0() + Duration::seconds(80)).await.unwrap();
    assert_eq!(used(t0()).await, Some(t0() + Duration::seconds(80)), "again after a minute");
}

async fn rotating_a_refresh_token_reports_reuse<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    s.insert_tokens(&tokens("1", "fam-1", None, "abc", "user-1")).await.unwrap();
    let first = s.rotate_refresh("refresh-1", t0()).await.unwrap().expect("found");
    assert_eq!(first.refreshed_at, None);
    assert_eq!(first.revoked_at, None);
    assert_eq!(
        (first.family_id.as_str(), first.client_id.as_str(), first.subject.as_str()),
        ("fam-1", "abc", "user-1")
    );
    assert_eq!((first.scope.as_str(), first.resource.as_str()), ("mcp", "https://mcp.example.com/mcp"));
    assert_eq!(first.refresh_expires_at, t0() + Duration::days(90));
    assert!(s.access("access-1", t0()).await.unwrap().is_none(), "rotating revokes the pair's access token");
    let again = s.rotate_refresh("refresh-1", t0() + Duration::minutes(1)).await.unwrap().unwrap();
    assert_eq!(again.refreshed_at, Some(t0()), "the second rotation sees the first");
    assert!(s.rotate_refresh("nope", t0()).await.unwrap().is_none());
}

async fn racing_requests_rotate_a_refresh_token_once<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    s.insert_tokens(&tokens("1", "fam-1", None, "abc", "user-1")).await.unwrap();
    let mut handles = vec![];
    for _ in 0..8 {
        let s = s.clone();
        handles.push(tokio::spawn(async move { s.rotate_refresh("refresh-1", t0()).await.unwrap().unwrap() }));
    }
    let mut fresh = 0;
    for h in handles {
        if h.await.unwrap().refreshed_at.is_none() {
            fresh += 1;
        }
    }
    assert_eq!(fresh, 1, "exactly one of eight racing requests rotates the refresh token");
}

async fn revoking_a_family_reaches_every_pair_in_it<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    s.insert_tokens(&tokens("1", "fam-1", None, "abc", "user-1")).await.unwrap();
    s.insert_tokens(&tokens("2", "fam-1", None, "abc", "user-1")).await.unwrap();
    s.insert_tokens(&tokens("3", "fam-2", None, "abc", "user-1")).await.unwrap();
    assert_eq!(s.revoke_family("fam-1", t0()).await.unwrap(), 2);
    assert!(s.access("access-1", t0()).await.unwrap().is_none());
    assert!(s.access("access-2", t0()).await.unwrap().is_none());
    assert!(s.access("access-3", t0()).await.unwrap().is_some(), "another family is untouched");
    assert_eq!(s.revoke_family("fam-1", t0()).await.unwrap(), 0, "already revoked pairs aren't counted again");
}

async fn a_replayed_code_revokes_the_families_it_started<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    s.insert_code(&code("h1", "abc", "user-1")).await.unwrap();
    s.insert_tokens(&tokens("1", "fam-1", Some("h1"), "abc", "user-1")).await.unwrap();
    // A refresh: same family, no code.
    s.insert_tokens(&tokens("2", "fam-1", None, "abc", "user-1")).await.unwrap();
    s.insert_tokens(&tokens("3", "fam-2", None, "abc", "user-1")).await.unwrap();
    assert_eq!(s.revoke_code_families("h1", t0()).await.unwrap(), 2);
    assert!(s.access("access-2", t0()).await.unwrap().is_none(), "the refreshed pair goes too");
    assert!(s.access("access-3", t0()).await.unwrap().is_some());
}

async fn revocation_finds_a_family_only_for_its_client<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc", "def"]).await;
    s.insert_tokens(&tokens("1", "fam-1", None, "abc", "user-1")).await.unwrap();
    assert_eq!(s.family_of("access-1", "abc").await.unwrap().as_deref(), Some("fam-1"));
    assert_eq!(s.family_of("refresh-1", "abc").await.unwrap().as_deref(), Some("fam-1"));
    assert_eq!(s.family_of("access-1", "def").await.unwrap(), None, "another client's token");
    assert_eq!(s.family_of("nope", "abc").await.unwrap(), None);
}

async fn connections_list_live_apps_newest_first<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc", "def", "ghi"]).await;
    s.insert_tokens(&tokens("1", "fam-1", None, "abc", "user-1")).await.unwrap();
    let mut later = tokens("2", "fam-2", None, "def", "user-1");
    later.created_at = t0() + Duration::hours(2);
    s.insert_tokens(&later).await.unwrap();
    // A revoked connection and someone else's aren't listed.
    s.insert_tokens(&tokens("3", "fam-3", None, "ghi", "user-1")).await.unwrap();
    s.revoke_family("fam-3", t0()).await.unwrap();
    s.insert_tokens(&tokens("4", "fam-4", None, "abc", "user-2")).await.unwrap();
    let list = s.connections("user-1", t0() + Duration::hours(3)).await.unwrap();
    let ids: Vec<&str> = list.iter().map(|c| c.client_id.as_str()).collect();
    assert_eq!(ids, ["def", "abc"]);
    assert_eq!(list[0].name, "App def");
    assert_eq!(list[1].connected_at, t0());
    assert!(s.connections("user-1", t0() + Duration::days(91)).await.unwrap().is_empty(), "expired refresh tokens");
}

async fn disconnecting_ends_tokens_and_unused_codes<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc", "def"]).await;
    s.insert_code(&code("h1", "abc", "user-1")).await.unwrap();
    s.insert_code(&code("h2", "def", "user-1")).await.unwrap();
    s.insert_tokens(&tokens("1", "fam-1", None, "abc", "user-1")).await.unwrap();
    s.insert_tokens(&tokens("2", "fam-2", None, "def", "user-1")).await.unwrap();
    assert_eq!(s.disconnect("user-1", "abc", t0()).await.unwrap(), 1);
    assert!(s.access("access-1", t0()).await.unwrap().is_none());
    assert!(s.access("access-2", t0()).await.unwrap().is_some(), "another app stays connected");
    assert!(s.consume_code("h1", t0()).await.unwrap().unwrap().was_used, "its unused code is spent");
    assert_eq!(s.disconnect_all("user-1", t0()).await.unwrap(), 1);
    assert!(s.access("access-2", t0()).await.unwrap().is_none());
    assert!(s.consume_code("h2", t0()).await.unwrap().unwrap().was_used);
}

async fn sweeping_deletes_only_what_is_no_use<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["used", "unused"]).await;
    s.client_connected("used", t0()).await.unwrap();
    let mut doc = client("https://app.example/c.json", Registration::MetadataDocument);
    doc.secret_hash = None;
    s.upsert_client(&doc).await.unwrap();
    s.insert_code(&code("expired", "used", "user-1")).await.unwrap();
    s.insert_code(&code("with-tokens", "used", "user-1")).await.unwrap();
    let mut fresh = code("fresh", "used", "user-1");
    fresh.expires_at = t0() + Duration::days(30);
    s.insert_code(&fresh).await.unwrap();
    s.insert_tokens(&tokens("1", "fam-1", Some("with-tokens"), "used", "user-1")).await.unwrap();
    let mut old = tokens("2", "fam-2", None, "used", "user-1");
    old.refresh_expires_at = t0() + Duration::days(1);
    s.insert_tokens(&old).await.unwrap();
    let swept = s.sweep(t0() + Duration::days(2)).await.unwrap();
    assert_eq!((swept.tokens, swept.codes, swept.clients), (1, 1, 1), "{swept:?}");
    assert!(s.client("unused").await.unwrap().is_none(), "a registered app nobody connected");
    assert!(s.client("used").await.unwrap().is_some());
    assert!(s.client("https://app.example/c.json").await.unwrap().is_some(), "a document's app is kept");
    assert!(s.consume_code("expired", t0()).await.unwrap().is_none());
    assert!(s.consume_code("with-tokens", t0()).await.unwrap().is_some(), "its tokens are live, so it stays");
    assert!(s.consume_code("fresh", t0()).await.unwrap().is_some());
    assert!(s.access("access-1", t0()).await.unwrap().is_some());
}

#[cfg(test)]
mod tests {
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_memory_store_conforms() {
        super::run(|| async { oauth_provider::memory::MemoryStorage::new() }).await;
    }
}
