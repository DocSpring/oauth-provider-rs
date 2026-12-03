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
//! It checks what the server relies on: that a code or refresh token is spent exactly once even when requests race,
//! that a replay revokes its whole family including tokens a racing request wrote, that revoking a family also
//! refuses later writes into it, that expired and revoked tokens never verify, and that sweeping deletes only what's
//! no use. A failure panics with the test's name.

use std::future::Future;
use std::sync::Arc;

use chrono::{DateTime, Duration, TimeZone, Utc};
use oauth_provider::clients::{Client, Registration};
use oauth_provider::storage::{Exchange, NewCode, NewTokens, Revoked, Rotation, Storage};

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
        t!(looking_up_a_code_changes_nothing),
        t!(a_code_is_exchanged_once_and_a_replay_revokes_its_tokens),
        t!(racing_exchanges_of_a_code_leave_no_live_tokens),
        t!(only_live_access_tokens_are_found),
        t!(using_an_access_token_is_noted_at_most_once_a_minute),
        t!(rotating_a_refresh_token_replaces_it_and_a_reuse_revokes_the_family),
        t!(racing_rotations_leave_no_live_tokens),
        t!(a_dead_refresh_token_rotates_nothing),
        t!(revoking_a_family_also_refuses_later_writes_into_it),
        t!(revocation_racing_rotation_leaves_no_live_tokens),
        t!(revocation_finds_a_family_only_for_its_client),
        t!(connections_list_live_apps_newest_first),
        t!(disconnecting_ends_tokens_and_unused_codes),
        t!(disconnecting_a_resource_ends_only_that_resource),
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
        redirect_uris: vec!["https://app.example/cb".into(), "http://127.0.0.1/cb?x=1,2".into()],
        secret_hash: Some("ab".repeat(32)),
        metadata_fetched_at: None,
        created_at: t0(),
        last_connected_at: None,
    }
}

fn code(hash: &str, family: &str, client_id: &str, subject: &str) -> NewCode {
    NewCode {
        code_hash: hash.to_string(),
        family_id: family.to_string(),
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

fn tokens(n: &str, family: &str, client_id: &str, subject: &str) -> NewTokens {
    NewTokens {
        family_id: family.to_string(),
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

/// A connection: a code for `family`, exchanged for tokens `n`.
async fn connect<S: Storage>(s: &S, n: &str, family: &str, client_id: &str, subject: &str) {
    connect_with(s, tokens(n, family, client_id, subject)).await;
}

async fn connect_with<S: Storage>(s: &S, t: NewTokens) {
    let hash = format!("code-{}", t.access_hash);
    s.insert_code(&code(&hash, &t.family_id, &t.client_id, &t.subject)).await.unwrap();
    assert_eq!(s.exchange_code(&hash, t0(), &t).await.unwrap(), Exchange::Issued);
}

async fn live<S: Storage>(s: &S, n: &str) -> bool {
    s.access(&format!("access-{n}"), t0()).await.unwrap().is_some()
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

async fn looking_up_a_code_changes_nothing<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    let c = code("h1", "fam-1", "abc", "user-1");
    s.insert_code(&c).await.unwrap();
    for _ in 0..2 {
        let found = s.code("h1").await.unwrap().expect("found");
        assert!(!found.used);
        assert_eq!(
            (found.family_id.as_str(), found.client_id.as_str(), found.subject.as_str()),
            ("fam-1", "abc", "user-1")
        );
        assert_eq!(
            (found.redirect_uri, found.code_challenge, found.resource),
            (c.redirect_uri.clone(), c.code_challenge.clone(), c.resource.clone())
        );
        assert_eq!((found.scope.as_str(), found.expires_at), ("mcp org:acme", c.expires_at));
    }
    assert!(s.code("nope").await.unwrap().is_none());
}

async fn a_code_is_exchanged_once_and_a_replay_revokes_its_tokens<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    s.insert_code(&code("h1", "fam-1", "abc", "user-1")).await.unwrap();
    assert_eq!(s.exchange_code("h1", t0(), &tokens("1", "fam-1", "abc", "user-1")).await.unwrap(), Exchange::Issued);
    let a = s.access("access-1", t0()).await.unwrap().expect("the exchanged tokens are live");
    assert_eq!(a.family_id, "fam-1");
    assert!(s.code("h1").await.unwrap().unwrap().used);
    assert_eq!(s.exchange_code("h1", t0(), &tokens("2", "fam-1", "abc", "user-1")).await.unwrap(), Exchange::Replayed);
    assert!(!live(&*s, "1").await, "a replay revokes the first exchange's tokens");
    assert!(!live(&*s, "2").await, "and stores nothing");
    assert_eq!(s.exchange_code("nope", t0(), &tokens("3", "x", "abc", "user-1")).await.unwrap(), Exchange::Unknown);
}

async fn racing_exchanges_of_a_code_leave_no_live_tokens<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    s.insert_code(&code("h1", "fam-1", "abc", "user-1")).await.unwrap();
    let mut handles = vec![];
    for i in 0..8 {
        let s = s.clone();
        handles.push(tokio::spawn(async move {
            s.exchange_code("h1", t0(), &tokens(&i.to_string(), "fam-1", "abc", "user-1")).await.unwrap()
        }));
    }
    let mut issued = 0;
    for h in handles {
        if h.await.unwrap() == Exchange::Issued {
            issued += 1;
        }
    }
    assert_eq!(issued, 1, "exactly one of eight racing exchanges issues tokens");
    for i in 0..8 {
        assert!(!live(&*s, &i.to_string()).await, "the replays revoked the winner's tokens too ({i})");
    }
}

async fn only_live_access_tokens_are_found<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    connect(&*s, "1", "fam-1", "abc", "user-1").await;
    let a = s.access("access-1", t0()).await.unwrap().expect("a live token is found");
    assert_eq!((a.subject.as_str(), a.client_id.as_str(), a.family_id.as_str()), ("user-1", "abc", "fam-1"));
    assert_eq!((a.resource.as_str(), a.scope.as_str()), ("https://mcp.example.com/mcp", "mcp"));
    assert_eq!(a.expires_at, t0() + Duration::hours(1));
    assert!(s.access("refresh-1", t0()).await.unwrap().is_none(), "a refresh token isn't an access token");
    assert!(s.access("access-1", t0() + Duration::hours(1)).await.unwrap().is_none(), "expired at its expiry");
    s.revoke_family("fam-1", t0()).await.unwrap();
    assert!(!live(&*s, "1").await, "revoked");
}

async fn using_an_access_token_is_noted_at_most_once_a_minute<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    connect(&*s, "1", "fam-1", "abc", "user-1").await;
    let used = || {
        let s = s.clone();
        async move { s.connections("user-1", t0()).await.unwrap()[0].last_used_at }
    };
    s.access("access-1", t0() + Duration::seconds(10)).await.unwrap();
    assert_eq!(used().await, Some(t0() + Duration::seconds(10)));
    s.access("access-1", t0() + Duration::seconds(30)).await.unwrap();
    assert_eq!(used().await, Some(t0() + Duration::seconds(10)), "not again within a minute");
    s.access("access-1", t0() + Duration::seconds(80)).await.unwrap();
    assert_eq!(used().await, Some(t0() + Duration::seconds(80)), "again after a minute");
}

async fn rotating_a_refresh_token_replaces_it_and_a_reuse_revokes_the_family<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    connect(&*s, "1", "fam-1", "abc", "user-1").await;
    for _ in 0..2 {
        let t = s.refresh_tokens("refresh-1").await.unwrap().expect("found");
        assert_eq!((t.family_id.as_str(), t.client_id.as_str(), t.subject.as_str()), ("fam-1", "abc", "user-1"));
        assert_eq!((t.scope.as_str(), t.resource.as_str()), ("mcp", "https://mcp.example.com/mcp"));
        assert_eq!((t.refresh_expires_at, t.refreshed_at, t.revoked_at), (t0() + Duration::days(90), None, None));
    }
    let at = t0() + Duration::minutes(1);
    assert_eq!(s.rotate("refresh-1", at, &tokens("2", "fam-1", "abc", "user-1")).await.unwrap(), Rotation::Rotated);
    assert!(!live(&*s, "1").await, "rotating revokes the old pair");
    assert!(live(&*s, "2").await, "the successor is live");
    let old = s.refresh_tokens("refresh-1").await.unwrap().unwrap();
    assert_eq!((old.refreshed_at, old.revoked_at), (Some(at), Some(at)));
    assert_eq!(s.rotate("refresh-1", at, &tokens("3", "fam-1", "abc", "user-1")).await.unwrap(), Rotation::Reused);
    assert!(!live(&*s, "2").await, "a reuse revokes the successor");
    assert!(!live(&*s, "3").await, "and stores nothing");
    assert_eq!(s.rotate("nope", at, &tokens("4", "x", "abc", "user-1")).await.unwrap(), Rotation::Unknown);
}

async fn racing_rotations_leave_no_live_tokens<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    connect(&*s, "0", "fam-1", "abc", "user-1").await;
    let mut handles = vec![];
    for i in 1..=8 {
        let s = s.clone();
        handles.push(tokio::spawn(async move {
            s.rotate("refresh-0", t0(), &tokens(&i.to_string(), "fam-1", "abc", "user-1")).await.unwrap()
        }));
    }
    let mut rotated = 0;
    for h in handles {
        if h.await.unwrap() == Rotation::Rotated {
            rotated += 1;
        }
    }
    assert_eq!(rotated, 1, "exactly one of eight racing rotations succeeds");
    for i in 0..=8 {
        assert!(!live(&*s, &i.to_string()).await, "the reuses revoked the winner's successor too ({i})");
    }
}

async fn a_dead_refresh_token_rotates_nothing<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    let mut expiring = tokens("1", "fam-1", "abc", "user-1");
    expiring.refresh_expires_at = t0() + Duration::days(1);
    connect_with(&*s, expiring).await;
    let late = t0() + Duration::days(1);
    assert_eq!(s.rotate("refresh-1", late, &tokens("2", "fam-1", "abc", "user-1")).await.unwrap(), Rotation::Dead);
    assert!(!live(&*s, "2").await);
    connect(&*s, "3", "fam-2", "abc", "user-1").await;
    s.revoke_family("fam-2", t0()).await.unwrap();
    assert_eq!(s.rotate("refresh-3", t0(), &tokens("4", "fam-2", "abc", "user-1")).await.unwrap(), Rotation::Dead);
    assert!(!live(&*s, "4").await);
    let t = s.refresh_tokens("refresh-3").await.unwrap().unwrap();
    assert_eq!(t.refreshed_at, None, "a dead token isn't marked used");
}

async fn revoking_a_family_also_refuses_later_writes_into_it<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    connect(&*s, "1", "fam-1", "abc", "user-1").await;
    assert_eq!(s.rotate("refresh-1", t0(), &tokens("2", "fam-1", "abc", "user-1")).await.unwrap(), Rotation::Rotated);
    connect(&*s, "3", "fam-other", "abc", "user-1").await;
    assert_eq!(s.revoke_family("fam-1", t0()).await.unwrap(), 1, "the live pair (the rotated one was already revoked)");
    assert!(!live(&*s, "2").await);
    assert!(live(&*s, "3").await, "another family is untouched");
    assert_eq!(s.revoke_family("fam-1", t0()).await.unwrap(), 0, "already revoked pairs aren't counted again");
    // A code approved for the revoked family can no longer store tokens.
    s.insert_code(&code("late", "fam-1", "abc", "user-1")).await.unwrap();
    assert_ne!(s.exchange_code("late", t0(), &tokens("4", "fam-1", "abc", "user-1")).await.unwrap(), Exchange::Issued);
    assert!(!live(&*s, "4").await);
}

async fn revocation_racing_rotation_leaves_no_live_tokens<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc"]).await;
    for round in 0..10 {
        let family = format!("fam-{round}");
        let first = format!("{round}-a");
        let second = format!("{round}-b");
        connect(&*s, &first, &family, "abc", "user-1").await;
        let (s1, s2) = (s.clone(), s.clone());
        let (f1, f2, old, sec) = (family.clone(), family.clone(), format!("refresh-{first}"), second.clone());
        let rotate =
            tokio::spawn(async move { s1.rotate(&old, t0(), &tokens(&sec, &f1, "abc", "user-1")).await.unwrap() });
        let revoke = tokio::spawn(async move { s2.revoke_family(&f2, t0()).await.unwrap() });
        rotate.await.unwrap();
        revoke.await.unwrap();
        assert!(!live(&*s, &first).await, "round {round}");
        assert!(!live(&*s, &second).await, "round {round}: a successor written in the race is revoked too");
    }
}

async fn revocation_finds_a_family_only_for_its_client<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc", "def"]).await;
    connect(&*s, "1", "fam-1", "abc", "user-1").await;
    assert_eq!(s.family_of("access-1", "abc").await.unwrap().as_deref(), Some("fam-1"));
    assert_eq!(s.family_of("refresh-1", "abc").await.unwrap().as_deref(), Some("fam-1"));
    assert_eq!(s.family_of("access-1", "def").await.unwrap(), None, "another client's token");
    assert_eq!(s.family_of("nope", "abc").await.unwrap(), None);
}

async fn connections_list_live_apps_newest_first<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc", "def", "ghi"]).await;
    connect(&*s, "1", "fam-1", "abc", "user-1").await;
    let mut later = tokens("2", "fam-2", "def", "user-1");
    later.created_at = t0() + Duration::hours(2);
    connect_with(&*s, later).await;
    // A revoked connection and someone else's aren't listed.
    connect(&*s, "3", "fam-3", "ghi", "user-1").await;
    s.revoke_family("fam-3", t0()).await.unwrap();
    connect(&*s, "4", "fam-4", "abc", "user-2").await;
    let list = s.connections("user-1", t0() + Duration::hours(3)).await.unwrap();
    let ids: Vec<&str> = list.iter().map(|c| c.client_id.as_str()).collect();
    assert_eq!(ids, ["def", "abc"]);
    assert_eq!(list[0].name, "App def");
    assert_eq!(list[1].connected_at, t0());
    assert!(s.connections("user-1", t0() + Duration::days(91)).await.unwrap().is_empty(), "expired refresh tokens");
}

async fn disconnecting_ends_tokens_and_unused_codes<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["abc", "def"]).await;
    s.insert_code(&code("h1", "fam-9", "abc", "user-1")).await.unwrap();
    s.insert_code(&code("h2", "fam-8", "def", "user-1")).await.unwrap();
    connect(&*s, "1", "fam-1", "abc", "user-1").await;
    connect(&*s, "2", "fam-2", "def", "user-1").await;
    assert_eq!(s.disconnect("user-1", "abc", t0()).await.unwrap(), 1);
    assert!(!live(&*s, "1").await);
    assert!(live(&*s, "2").await, "another app stays connected");
    assert!(s.code("h1").await.unwrap().unwrap().used, "its unused code is spent");
    assert_ne!(s.exchange_code("h1", t0(), &tokens("5", "fam-9", "abc", "user-1")).await.unwrap(), Exchange::Issued);
    assert_eq!(s.disconnect_all("user-1", t0()).await.unwrap(), 1);
    assert!(!live(&*s, "2").await);
    assert_ne!(s.exchange_code("h2", t0(), &tokens("6", "fam-8", "def", "user-1")).await.unwrap(), Exchange::Issued);
    assert!(!live(&*s, "6").await);
}

/// A connection to `resource`: a code for `family`, exchanged for tokens `n`.
async fn connect_to<S: Storage>(s: &S, n: &str, family: &str, client_id: &str, subject: &str, resource: &str) {
    let mut t = tokens(n, family, client_id, subject);
    t.resource = resource.to_string();
    let hash = format!("code-{}", t.access_hash);
    s.insert_code(&NewCode { resource: resource.to_string(), ..code(&hash, family, client_id, subject) })
        .await
        .unwrap();
    assert_eq!(s.exchange_code(&hash, t0(), &t).await.unwrap(), Exchange::Issued);
}

async fn disconnecting_a_resource_ends_only_that_resource<S: Storage>(s: Arc<S>) {
    const ADMIN: &str = "https://mcp.example.com/mcp/admin";
    let admin_code = |hash: &str, family: &str, client_id: &str, subject: &str| NewCode {
        resource: ADMIN.to_string(),
        ..code(hash, family, client_id, subject)
    };
    with_clients(&*s, &["abc", "def"]).await;
    // user-1 on the admin resource: two apps (one refreshed once), a code not yet exchanged, and a connection that
    // was revoked before.
    connect_to(&*s, "1", "fam-1", "abc", "user-1", ADMIN).await;
    let mut successor = tokens("1b", "fam-1", "abc", "user-1");
    successor.resource = ADMIN.to_string();
    assert_eq!(s.rotate("refresh-1", t0(), &successor).await.unwrap(), Rotation::Rotated);
    connect_to(&*s, "2", "fam-2", "def", "user-1", ADMIN).await;
    s.insert_code(&admin_code("h-admin", "fam-3", "def", "user-1")).await.unwrap();
    connect_to(&*s, "8", "fam-8", "abc", "user-1", ADMIN).await;
    s.revoke_family("fam-8", t0()).await.unwrap();
    // user-1 on another resource, and user-2 on the admin resource.
    connect(&*s, "4", "fam-4", "abc", "user-1").await;
    s.insert_code(&code("h-mcp", "fam-5", "abc", "user-1")).await.unwrap();
    connect_to(&*s, "6", "fam-6", "abc", "user-2", ADMIN).await;
    s.insert_code(&admin_code("h-other", "fam-7", "abc", "user-2")).await.unwrap();

    let revoked = s.disconnect_resource("user-1", ADMIN, t0()).await.unwrap();
    assert_eq!(revoked, Revoked { families: 3, tokens: 2, codes: 1 }, "fam-1, fam-2 and fam-3; not fam-8 again");
    assert!(!live(&*s, "1b").await && !live(&*s, "2").await);
    assert_ne!(s.rotate("refresh-1b", t0(), &tokens("9", "fam-1", "abc", "user-1")).await.unwrap(), Rotation::Rotated);
    assert!(!live(&*s, "9").await);
    assert!(s.code("h-admin").await.unwrap().unwrap().used, "the code not yet exchanged is spent");
    let mut late = tokens("10", "fam-3", "def", "user-1");
    late.resource = ADMIN.to_string();
    assert_ne!(s.exchange_code("h-admin", t0(), &late).await.unwrap(), Exchange::Issued);
    assert!(!live(&*s, "10").await);

    assert!(live(&*s, "4").await, "their connection to another resource stays");
    assert!(!s.code("h-mcp").await.unwrap().unwrap().used, "and their code for it");
    assert!(live(&*s, "6").await, "someone else's admin connection stays");
    assert!(!s.code("h-other").await.unwrap().unwrap().used, "and their code");

    assert_eq!(s.disconnect_resource("user-1", ADMIN, t0()).await.unwrap(), Revoked::default(), "again: nothing more");
    assert_eq!(s.disconnect_resource("user-3", ADMIN, t0()).await.unwrap(), Revoked::default(), "someone with nothing");
}

async fn sweeping_deletes_only_what_is_no_use<S: Storage>(s: Arc<S>) {
    with_clients(&*s, &["used", "unused"]).await;
    s.client_connected("used", t0()).await.unwrap();
    let doc = |id: &str| Client { secret_hash: None, ..client(id, Registration::MetadataDocument) };
    s.upsert_client(&doc("https://app.example/connected.json")).await.unwrap();
    s.client_connected("https://app.example/connected.json", t0()).await.unwrap();
    s.upsert_client(&doc("https://app.example/never.json")).await.unwrap();
    s.insert_code(&code("expired", "fam-x", "used", "user-1")).await.unwrap();
    let mut fresh = code("fresh", "fam-y", "used", "user-1");
    fresh.expires_at = t0() + Duration::days(30);
    s.insert_code(&fresh).await.unwrap();
    connect(&*s, "1", "fam-1", "used", "user-1").await;
    let mut old = tokens("2", "fam-2", "used", "user-1");
    old.refresh_expires_at = t0() + Duration::days(1);
    connect_with(&*s, old).await;
    let swept = s.sweep(t0() + Duration::days(2)).await.unwrap();
    assert_eq!((swept.tokens, swept.clients), (1, 2), "{swept:?}");
    // The expired codes: "expired", and the old pair's code (its tokens are gone). The live pair's code stays.
    assert_eq!(swept.codes, 2, "{swept:?}");
    assert!(s.client("unused").await.unwrap().is_none(), "a registered app nobody connected");
    assert!(s.client("https://app.example/never.json").await.unwrap().is_none(), "a document's app nobody connected");
    assert!(s.client("used").await.unwrap().is_some());
    assert!(s.client("https://app.example/connected.json").await.unwrap().is_some());
    assert!(s.code("expired").await.unwrap().is_none());
    assert!(s.code("code-access-1").await.unwrap().is_some(), "its tokens are live, so it stays");
    assert!(s.code("fresh").await.unwrap().is_some());
    assert!(live(&*s, "1").await);
}

#[cfg(test)]
mod tests {
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_memory_store_conforms() {
        super::run(|| async { oauth_provider::memory::MemoryStorage::new() }).await;
    }
}
