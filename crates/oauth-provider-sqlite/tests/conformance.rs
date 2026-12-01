//! The storage conformance suite against a SQLite file in a temporary folder, a fresh one for each case.

use oauth_provider_sqlite::SqliteStorage;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sqlite_storage_conforms() {
    let dir = tempfile::tempdir().expect("a temporary folder");
    let n = std::sync::atomic::AtomicUsize::new(0);
    oauth_provider_storage_tests::run(|| {
        let path = dir.path().join(format!("case-{}.db", n.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        async move {
            let options = SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal)
                .busy_timeout(std::time::Duration::from_secs(30))
                .foreign_keys(true);
            let pool = SqlitePoolOptions::new().max_connections(4).connect_with(options).await.expect("open");
            let storage = SqliteStorage::new(pool);
            storage.migrate().await.expect("migrate");
            storage.migrate().await.expect("migrate again");
            storage
        }
    })
    .await;
}
