//! PostgreSQL storage for `oauth-provider`, on sqlx.
//!
//! Three tables: `oauth_clients`, `oauth_codes` and `oauth_tokens` (`SCHEMA`). Run `PostgresStorage::migrate` at boot,
//! or copy `SCHEMA` into your own migrations. Every secret column holds a SHA-256 digest, never the secret.
//!
//! Codes and refresh tokens are consumed with one `UPDATE ... RETURNING` whose `SET` expressions read the row as it
//! was, so concurrent requests are serialised by the row lock and exactly one sees a fresh code or token.
//!
//! ```no_run
//! # async fn boot() -> Result<(), Box<dyn std::error::Error>> {
//! let pool = sqlx::PgPool::connect("postgres://localhost/app").await?;
//! let storage = oauth_provider_postgres::PostgresStorage::new(pool);
//! storage.migrate().await?;
//! # Ok(()) }
//! ```

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use oauth_provider::clients::{Client, Registration};
use oauth_provider::storage::{
    Access, Code, Connection, Consumed, NewCode, NewTokens, Result, Storage, StorageError, Swept, Tokens,
};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Row};

/// The tables, as `CREATE TABLE IF NOT EXISTS` statements.
pub const SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS oauth_clients (
  client_id TEXT PRIMARY KEY,
  registration TEXT NOT NULL CHECK (registration IN ('dynamic', 'metadata_document')),
  name TEXT NOT NULL,
  client_uri TEXT,
  redirect_uris TEXT[] NOT NULL,
  secret_hash TEXT,
  metadata_fetched_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL,
  last_connected_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS oauth_codes (
  code_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES oauth_clients (client_id) ON DELETE CASCADE,
  subject TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  resource TEXT NOT NULL,
  scope TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ,
  -- Set by each consume: whether the code had been used before it.
  replayed BOOLEAN NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS oauth_codes_subject ON oauth_codes (subject, client_id);
CREATE INDEX IF NOT EXISTS oauth_codes_expires ON oauth_codes (expires_at);
CREATE TABLE IF NOT EXISTS oauth_tokens (
  id BIGSERIAL PRIMARY KEY,
  family_id TEXT NOT NULL,
  code_hash TEXT,
  client_id TEXT NOT NULL REFERENCES oauth_clients (client_id) ON DELETE CASCADE,
  subject TEXT NOT NULL,
  access_hash TEXT NOT NULL UNIQUE,
  refresh_hash TEXT NOT NULL UNIQUE,
  resource TEXT NOT NULL,
  scope TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  access_expires_at TIMESTAMPTZ NOT NULL,
  refresh_expires_at TIMESTAMPTZ NOT NULL,
  refreshed_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ,
  last_used_at TIMESTAMPTZ,
  -- Set by each rotation: what the pair was before it (0 live, 1 revoked, 2 already refreshed).
  rotation SMALLINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS oauth_tokens_family ON oauth_tokens (family_id);
CREATE INDEX IF NOT EXISTS oauth_tokens_code ON oauth_tokens (code_hash) WHERE code_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS oauth_tokens_subject ON oauth_tokens (subject, client_id);
CREATE INDEX IF NOT EXISTS oauth_tokens_refresh_expires ON oauth_tokens (refresh_expires_at);
";

/// `Storage` on a PostgreSQL pool.
#[derive(Debug, Clone)]
pub struct PostgresStorage {
    pool: PgPool,
}

fn db(e: sqlx::Error) -> StorageError {
    StorageError::new(e)
}

const CLIENT_COLUMNS: &str =
    "client_id, registration, name, client_uri, redirect_uris, secret_hash, metadata_fetched_at, created_at, last_connected_at";

fn client_from(row: &PgRow) -> Result<Client> {
    let registration: String = row.try_get("registration").map_err(db)?;
    Ok(Client {
        client_id: row.try_get("client_id").map_err(db)?,
        registration: Registration::parse(&registration)
            .ok_or_else(|| StorageError::msg(format!("unknown registration {registration}")))?,
        name: row.try_get("name").map_err(db)?,
        client_uri: row.try_get("client_uri").map_err(db)?,
        redirect_uris: row.try_get("redirect_uris").map_err(db)?,
        secret_hash: row.try_get("secret_hash").map_err(db)?,
        metadata_fetched_at: row.try_get("metadata_fetched_at").map_err(db)?,
        created_at: row.try_get("created_at").map_err(db)?,
        last_connected_at: row.try_get("last_connected_at").map_err(db)?,
    })
}

impl PostgresStorage {
    /// Storage on this pool.
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The pool.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Creates the tables if they don't exist (`SCHEMA`).
    ///
    /// # Errors
    /// A database error.
    pub async fn migrate(&self) -> Result<()> {
        sqlx::raw_sql(sqlx::AssertSqlSafe(SCHEMA)).execute(&self.pool).await.map_err(db)?;
        Ok(())
    }
}

#[async_trait]
impl Storage for PostgresStorage {
    async fn client(&self, client_id: &str) -> Result<Option<Client>> {
        let sql = format!("SELECT {CLIENT_COLUMNS} FROM oauth_clients WHERE client_id = $1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(client_id).fetch_optional(&self.pool).await.map_err(db)?;
        row.as_ref().map(client_from).transpose()
    }

    async fn insert_client(&self, c: &Client) -> Result<()> {
        sqlx::query(
            "INSERT INTO oauth_clients (client_id, registration, name, client_uri, redirect_uris, secret_hash,
               metadata_fetched_at, created_at, last_connected_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&c.client_id)
        .bind(c.registration.as_str())
        .bind(&c.name)
        .bind(&c.client_uri)
        .bind(&c.redirect_uris)
        .bind(&c.secret_hash)
        .bind(c.metadata_fetched_at)
        .bind(c.created_at)
        .bind(c.last_connected_at)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(())
    }

    async fn upsert_client(&self, c: &Client) -> Result<Client> {
        let sql = format!(
            "INSERT INTO oauth_clients (client_id, registration, name, client_uri, redirect_uris, secret_hash,
               metadata_fetched_at, created_at, last_connected_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
             ON CONFLICT (client_id) DO UPDATE SET registration = EXCLUDED.registration, name = EXCLUDED.name,
               client_uri = EXCLUDED.client_uri, redirect_uris = EXCLUDED.redirect_uris,
               secret_hash = EXCLUDED.secret_hash, metadata_fetched_at = EXCLUDED.metadata_fetched_at
             RETURNING {CLIENT_COLUMNS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(&c.client_id)
            .bind(c.registration.as_str())
            .bind(&c.name)
            .bind(&c.client_uri)
            .bind(&c.redirect_uris)
            .bind(&c.secret_hash)
            .bind(c.metadata_fetched_at)
            .bind(c.created_at)
            .bind(c.last_connected_at)
            .fetch_one(&self.pool)
            .await
            .map_err(db)?;
        client_from(&row)
    }

    async fn client_connected(&self, client_id: &str, at: DateTime<Utc>) -> Result<()> {
        sqlx::query("UPDATE oauth_clients SET last_connected_at = $2 WHERE client_id = $1")
            .bind(client_id)
            .bind(at)
            .execute(&self.pool)
            .await
            .map_err(db)?;
        Ok(())
    }

    async fn insert_code(&self, c: &NewCode) -> Result<()> {
        sqlx::query(
            "INSERT INTO oauth_codes (code_hash, client_id, subject, redirect_uri, code_challenge, resource, scope,
               created_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&c.code_hash)
        .bind(&c.client_id)
        .bind(&c.subject)
        .bind(&c.redirect_uri)
        .bind(&c.code_challenge)
        .bind(&c.resource)
        .bind(&c.scope)
        .bind(c.created_at)
        .bind(c.expires_at)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(())
    }

    async fn consume_code(&self, code_hash: &str, at: DateTime<Utc>) -> Result<Option<Consumed>> {
        let row = sqlx::query(
            "UPDATE oauth_codes SET replayed = used_at IS NOT NULL, used_at = COALESCE(used_at, $2)
             WHERE code_hash = $1
             RETURNING code_hash, client_id, subject, redirect_uri, code_challenge, resource, scope, expires_at, replayed",
        )
        .bind(code_hash)
        .bind(at)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(Consumed {
            code: Code {
                code_hash: r.try_get("code_hash").map_err(db)?,
                client_id: r.try_get("client_id").map_err(db)?,
                subject: r.try_get("subject").map_err(db)?,
                redirect_uri: r.try_get("redirect_uri").map_err(db)?,
                code_challenge: r.try_get("code_challenge").map_err(db)?,
                resource: r.try_get("resource").map_err(db)?,
                scope: r.try_get("scope").map_err(db)?,
                expires_at: r.try_get("expires_at").map_err(db)?,
            },
            was_used: r.try_get("replayed").map_err(db)?,
        }))
    }

    async fn insert_tokens(&self, t: &NewTokens) -> Result<()> {
        sqlx::query(
            "INSERT INTO oauth_tokens (family_id, code_hash, client_id, subject, access_hash, refresh_hash, resource,
               scope, created_at, access_expires_at, refresh_expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&t.family_id)
        .bind(&t.code_hash)
        .bind(&t.client_id)
        .bind(&t.subject)
        .bind(&t.access_hash)
        .bind(&t.refresh_hash)
        .bind(&t.resource)
        .bind(&t.scope)
        .bind(t.created_at)
        .bind(t.access_expires_at)
        .bind(t.refresh_expires_at)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(())
    }

    async fn rotate_refresh(&self, refresh_hash: &str, at: DateTime<Utc>) -> Result<Option<Tokens>> {
        let row = sqlx::query(
            "UPDATE oauth_tokens SET
               rotation = CASE WHEN refreshed_at IS NOT NULL THEN 2 WHEN revoked_at IS NOT NULL THEN 1 ELSE 0 END,
               refreshed_at = COALESCE(refreshed_at, $2), revoked_at = COALESCE(revoked_at, $2)
             WHERE refresh_hash = $1
             RETURNING family_id, client_id, subject, resource, scope, refresh_expires_at, refreshed_at, revoked_at,
               rotation",
        )
        .bind(refresh_hash)
        .bind(at)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(r) = row else { return Ok(None) };
        let rotation: i16 = r.try_get("rotation").map_err(db)?;
        let refreshed_at: Option<DateTime<Utc>> = r.try_get("refreshed_at").map_err(db)?;
        let revoked_at: Option<DateTime<Utc>> = r.try_get("revoked_at").map_err(db)?;
        Ok(Some(Tokens {
            family_id: r.try_get("family_id").map_err(db)?,
            client_id: r.try_get("client_id").map_err(db)?,
            subject: r.try_get("subject").map_err(db)?,
            resource: r.try_get("resource").map_err(db)?,
            scope: r.try_get("scope").map_err(db)?,
            refresh_expires_at: r.try_get("refresh_expires_at").map_err(db)?,
            refreshed_at: refreshed_at.filter(|_| rotation == 2),
            revoked_at: revoked_at.filter(|_| rotation >= 1),
        }))
    }

    async fn revoke_family(&self, family_id: &str, at: DateTime<Utc>) -> Result<u64> {
        let r = sqlx::query("UPDATE oauth_tokens SET revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL")
            .bind(family_id)
            .bind(at)
            .execute(&self.pool)
            .await
            .map_err(db)?;
        Ok(r.rows_affected())
    }

    async fn revoke_code_families(&self, code_hash: &str, at: DateTime<Utc>) -> Result<u64> {
        let r = sqlx::query(
            "UPDATE oauth_tokens SET revoked_at = $2 WHERE revoked_at IS NULL AND family_id IN
               (SELECT family_id FROM oauth_tokens WHERE code_hash = $1)",
        )
        .bind(code_hash)
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(db)?;
        Ok(r.rows_affected())
    }

    async fn family_of(&self, token_hash: &str, client_id: &str) -> Result<Option<String>> {
        sqlx::query_scalar(
            "SELECT family_id FROM oauth_tokens WHERE (access_hash = $1 OR refresh_hash = $1) AND client_id = $2",
        )
        .bind(token_hash)
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)
    }

    async fn access(&self, access_hash: &str, at: DateTime<Utc>) -> Result<Option<Access>> {
        let row = sqlx::query(
            "UPDATE oauth_tokens SET last_used_at = CASE
               WHEN last_used_at IS NULL OR last_used_at < $3 THEN $2 ELSE last_used_at END
             WHERE access_hash = $1 AND revoked_at IS NULL AND access_expires_at > $2
             RETURNING family_id, client_id, subject, resource, scope, access_expires_at",
        )
        .bind(access_hash)
        .bind(at)
        .bind(at - Duration::minutes(1))
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(Access {
            family_id: r.try_get("family_id").map_err(db)?,
            client_id: r.try_get("client_id").map_err(db)?,
            subject: r.try_get("subject").map_err(db)?,
            resource: r.try_get("resource").map_err(db)?,
            scope: r.try_get("scope").map_err(db)?,
            expires_at: r.try_get("access_expires_at").map_err(db)?,
        }))
    }

    async fn connections(&self, subject: &str, at: DateTime<Utc>) -> Result<Vec<Connection>> {
        let rows = sqlx::query(
            "SELECT t.client_id, COALESCE(c.name, t.client_id) AS name, min(t.created_at) AS connected_at,
               max(t.last_used_at) AS last_used_at
             FROM oauth_tokens t LEFT JOIN oauth_clients c ON c.client_id = t.client_id
             WHERE t.subject = $1 AND t.family_id IN (SELECT family_id FROM oauth_tokens
               WHERE subject = $1 AND revoked_at IS NULL AND refresh_expires_at > $2)
             GROUP BY t.client_id, c.name ORDER BY max(t.created_at) DESC, t.client_id LIMIT 100",
        )
        .bind(subject)
        .bind(at)
        .fetch_all(&self.pool)
        .await
        .map_err(db)?;
        rows.iter()
            .map(|r| {
                Ok(Connection {
                    client_id: r.try_get("client_id").map_err(db)?,
                    name: r.try_get("name").map_err(db)?,
                    connected_at: r.try_get("connected_at").map_err(db)?,
                    last_used_at: r.try_get("last_used_at").map_err(db)?,
                })
            })
            .collect()
    }

    async fn disconnect(&self, subject: &str, client_id: &str, at: DateTime<Utc>) -> Result<u64> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        sqlx::query(
            "UPDATE oauth_codes SET used_at = $3 WHERE subject = $1 AND client_id = $2 AND used_at IS NULL",
        )
        .bind(subject)
        .bind(client_id)
        .bind(at)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        let r = sqlx::query(
            "UPDATE oauth_tokens SET revoked_at = $3 WHERE subject = $1 AND client_id = $2 AND revoked_at IS NULL",
        )
        .bind(subject)
        .bind(client_id)
        .bind(at)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(r.rows_affected())
    }

    async fn disconnect_all(&self, subject: &str, at: DateTime<Utc>) -> Result<u64> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        sqlx::query("UPDATE oauth_codes SET used_at = $2 WHERE subject = $1 AND used_at IS NULL")
            .bind(subject)
            .bind(at)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        let r = sqlx::query("UPDATE oauth_tokens SET revoked_at = $2 WHERE subject = $1 AND revoked_at IS NULL")
            .bind(subject)
            .bind(at)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(r.rows_affected())
    }

    async fn sweep(&self, before: DateTime<Utc>) -> Result<Swept> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let tokens = sqlx::query("DELETE FROM oauth_tokens WHERE refresh_expires_at < $1")
            .bind(before)
            .execute(&mut *tx)
            .await
            .map_err(db)?
            .rows_affected();
        let codes = sqlx::query(
            "DELETE FROM oauth_codes WHERE expires_at < $1 AND NOT EXISTS
               (SELECT 1 FROM oauth_tokens t WHERE t.code_hash = oauth_codes.code_hash AND t.revoked_at IS NULL)",
        )
        .bind(before)
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        let clients = sqlx::query(
            "DELETE FROM oauth_clients WHERE registration = 'dynamic' AND last_connected_at IS NULL AND created_at < $1",
        )
        .bind(before)
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        tx.commit().await.map_err(db)?;
        Ok(Swept { codes, tokens, clients })
    }
}
