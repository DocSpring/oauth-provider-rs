//! The storage conformance suite against a real PostgreSQL. Set `OAUTH_PROVIDER_TEST_POSTGRES_URL` to an empty
//! database this test may write to (it drops and recreates the oauth tables, and truncates them before each case). Without it the test is skipped,
//! except in CI, where it fails.

use oauth_provider_postgres::PostgresStorage;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn postgres_storage_conforms() {
    let Ok(url) = std::env::var("OAUTH_PROVIDER_TEST_POSTGRES_URL") else {
        assert!(std::env::var("CI").is_err(), "set OAUTH_PROVIDER_TEST_POSTGRES_URL in CI");
        eprintln!("skipped: OAUTH_PROVIDER_TEST_POSTGRES_URL isn't set");
        return;
    };
    let pool = sqlx::PgPool::connect(&url).await.expect("connect to the test database");
    sqlx::raw_sql("DROP TABLE IF EXISTS oauth_tokens, oauth_codes, oauth_families, oauth_clients")
        .execute(&pool)
        .await
        .expect("drop the old tables");
    PostgresStorage::new(pool.clone()).migrate().await.expect("migrate");
    // Twice, to check the schema can be applied again.
    PostgresStorage::new(pool.clone()).migrate().await.expect("migrate again");
    oauth_provider_storage_tests::run(|| {
        let pool = pool.clone();
        async move {
            sqlx::query("TRUNCATE oauth_tokens, oauth_codes, oauth_families, oauth_clients")
                .execute(&pool)
                .await
                .expect("truncate");
            PostgresStorage::new(pool)
        }
    })
    .await;
}
