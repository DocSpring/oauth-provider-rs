//! PostgreSQL storage for `oauth-provider`, on sqlx.
//!
//! Four tables: `oauth_clients`, `oauth_codes`, `oauth_tokens` and `oauth_families` (`SCHEMA`). Run
//! `PostgresStorage::migrate` at boot, or copy `SCHEMA` into your own migrations. Every secret column holds a SHA-256
//! digest, never the secret.
//!
//! Exchanging a code, rotating a refresh token, revoking a family and disconnecting each run in one transaction, and
//! take their row locks in one order (codes, then families, then tokens), so they serialise without deadlocking:
//! a replay revokes the tokens a racing request wrote, or that request sees the revocation and writes nothing.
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
    Access, Code, Connection, Exchange, NewCode, NewTokens, Result, Revoked, Rotation, Storage, StorageError, Swept,
    Tokens,
};
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, PgPool, Row};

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
  family_id TEXT NOT NULL,
  client_id TEXT NOT NULL REFERENCES oauth_clients (client_id) ON DELETE CASCADE,
  subject TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  resource TEXT NOT NULL,
  scope TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ NOT NULL,
  used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS oauth_codes_subject ON oauth_codes (subject, client_id);
CREATE INDEX IF NOT EXISTS oauth_codes_expires ON oauth_codes (expires_at);
-- One row per connection that has tokens or was revoked: the lock that serialises writes into a family with its
-- revocation, and the record that a revoked family stays revoked.
CREATE TABLE IF NOT EXISTS oauth_families (
  family_id TEXT PRIMARY KEY,
  revoked_at TIMESTAMPTZ
);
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
  last_used_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS oauth_tokens_family ON oauth_tokens (family_id);
CREATE INDEX IF NOT EXISTS oauth_tokens_code ON oauth_tokens (code_hash) WHERE code_hash IS NOT NULL;
CREATE INDEX IF NOT EXISTS oauth_tokens_subject ON oauth_tokens (subject, client_id);
CREATE INDEX IF NOT EXISTS oauth_tokens_refresh_expires ON oauth_tokens (refresh_expires_at);
";

/// `Storage` on a PostgreSQL pool.
pub struct PostgresStorage {
    pool: PgPool,
}

fn db(e: sqlx::Error) -> StorageError {
    StorageError::new(e)
}

const CLIENT_COLUMNS: &str = "client_id, registration, name, client_uri, redirect_uris, secret_hash, metadata_fetched_at, created_at, last_connected_at";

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
            "INSERT INTO oauth_codes (code_hash, family_id, client_id, subject, redirect_uri, code_challenge, resource,
               scope, created_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(&c.code_hash)
        .bind(&c.family_id)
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

    async fn code(&self, code_hash: &str) -> Result<Option<Code>> {
        let row = sqlx::query(
            "SELECT code_hash, family_id, client_id, subject, redirect_uri, code_challenge, resource, scope, expires_at,
               used_at IS NOT NULL AS used
             FROM oauth_codes WHERE code_hash = $1",
        )
        .bind(code_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(Code {
            code_hash: r.try_get("code_hash").map_err(db)?,
            family_id: r.try_get("family_id").map_err(db)?,
            client_id: r.try_get("client_id").map_err(db)?,
            subject: r.try_get("subject").map_err(db)?,
            redirect_uri: r.try_get("redirect_uri").map_err(db)?,
            code_challenge: r.try_get("code_challenge").map_err(db)?,
            resource: r.try_get("resource").map_err(db)?,
            scope: r.try_get("scope").map_err(db)?,
            expires_at: r.try_get("expires_at").map_err(db)?,
            used: r.try_get("used").map_err(db)?,
        }))
    }

    async fn exchange_code(&self, code_hash: &str, at: DateTime<Utc>, t: &NewTokens) -> Result<Exchange> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let row = sqlx::query(
            "SELECT family_id, used_at IS NOT NULL AS used FROM oauth_codes WHERE code_hash = $1 FOR UPDATE",
        )
        .bind(code_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?;
        let Some(r) = row else { return Ok(Exchange::Unknown) };
        let family: String = r.try_get("family_id").map_err(db)?;
        let used: bool = r.try_get("used").map_err(db)?;
        sqlx::query("UPDATE oauth_codes SET used_at = COALESCE(used_at, $2) WHERE code_hash = $1")
            .bind(code_hash)
            .bind(at)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        let family_revoked = lock_family(&mut tx, &family).await?;
        if used || family_revoked {
            revoke_family_in(&mut tx, &family, at).await?;
            tx.commit().await.map_err(db)?;
            return Ok(Exchange::Replayed);
        }
        insert_tokens(&mut tx, &family, Some(code_hash), t).await?;
        tx.commit().await.map_err(db)?;
        Ok(Exchange::Issued)
    }

    async fn refresh_tokens(&self, refresh_hash: &str) -> Result<Option<Tokens>> {
        let row = sqlx::query(
            "SELECT family_id, client_id, subject, resource, scope, refresh_expires_at, refreshed_at, revoked_at
             FROM oauth_tokens WHERE refresh_hash = $1",
        )
        .bind(refresh_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(r) = row else { return Ok(None) };
        Ok(Some(Tokens {
            family_id: r.try_get("family_id").map_err(db)?,
            client_id: r.try_get("client_id").map_err(db)?,
            subject: r.try_get("subject").map_err(db)?,
            resource: r.try_get("resource").map_err(db)?,
            scope: r.try_get("scope").map_err(db)?,
            refresh_expires_at: r.try_get("refresh_expires_at").map_err(db)?,
            refreshed_at: r.try_get("refreshed_at").map_err(db)?,
            revoked_at: r.try_get("revoked_at").map_err(db)?,
        }))
    }

    async fn rotate(&self, refresh_hash: &str, at: DateTime<Utc>, successor: &NewTokens) -> Result<Rotation> {
        // The family first (a token's family never changes), so the locks are taken in the same order as
        // `revoke_family`: the family's row, then the token's.
        let family: Option<String> = sqlx::query_scalar("SELECT family_id FROM oauth_tokens WHERE refresh_hash = $1")
            .bind(refresh_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(db)?;
        let Some(family) = family else { return Ok(Rotation::Unknown) };
        let mut tx = self.pool.begin().await.map_err(db)?;
        let family_revoked = lock_family(&mut tx, &family).await?;
        let r = sqlx::query(
            "SELECT refreshed_at IS NOT NULL AS refreshed, revoked_at IS NOT NULL AS revoked, refresh_expires_at
             FROM oauth_tokens WHERE refresh_hash = $1 FOR UPDATE",
        )
        .bind(refresh_hash)
        .fetch_one(&mut *tx)
        .await
        .map_err(db)?;
        let refreshed: bool = r.try_get("refreshed").map_err(db)?;
        let revoked: bool = r.try_get("revoked").map_err(db)?;
        let expires: DateTime<Utc> = r.try_get("refresh_expires_at").map_err(db)?;
        if refreshed {
            revoke_family_in(&mut tx, &family, at).await?;
            tx.commit().await.map_err(db)?;
            return Ok(Rotation::Reused);
        }
        if revoked || family_revoked || expires <= at {
            tx.rollback().await.map_err(db)?;
            return Ok(Rotation::Dead);
        }
        sqlx::query("UPDATE oauth_tokens SET refreshed_at = $2, revoked_at = $2 WHERE refresh_hash = $1")
            .bind(refresh_hash)
            .bind(at)
            .execute(&mut *tx)
            .await
            .map_err(db)?;
        insert_tokens(&mut tx, &family, None, successor).await?;
        tx.commit().await.map_err(db)?;
        Ok(Rotation::Rotated)
    }

    async fn revoke_family(&self, family_id: &str, at: DateTime<Utc>) -> Result<u64> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        let n = revoke_family_in(&mut tx, family_id, at).await?;
        tx.commit().await.map_err(db)?;
        Ok(n)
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
        // A read on every request, and a write at most once a minute per token, so parallel requests with one token
        // don't queue on its row.
        let row = sqlx::query(
            "SELECT id, family_id, client_id, subject, resource, scope, access_expires_at,
               last_used_at IS NULL OR last_used_at < $3 AS stale
             FROM oauth_tokens WHERE access_hash = $1 AND revoked_at IS NULL AND access_expires_at > $2",
        )
        .bind(access_hash)
        .bind(at)
        .bind(at - Duration::minutes(1))
        .fetch_optional(&self.pool)
        .await
        .map_err(db)?;
        let Some(r) = row else { return Ok(None) };
        if r.try_get::<bool, _>("stale").map_err(db)? {
            sqlx::query("UPDATE oauth_tokens SET last_used_at = $2 WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $3)")
                .bind(r.try_get::<i64, _>("id").map_err(db)?)
                .bind(at)
                .bind(at - Duration::minutes(1))
                .execute(&self.pool)
                .await
                .map_err(db)?;
        }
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
        self.disconnect_where(subject, Some(client_id), at).await
    }

    async fn disconnect_all(&self, subject: &str, at: DateTime<Utc>) -> Result<u64> {
        self.disconnect_where(subject, None, at).await
    }

    async fn disconnect_resource(&self, subject: &str, resource: &str, at: DateTime<Utc>) -> Result<Revoked> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        // Codes, then families, then tokens: the same order as an exchange.
        let spent: Vec<String> = sqlx::query_scalar(
            "UPDATE oauth_codes SET used_at = $3 WHERE subject = $1 AND resource = $2 AND used_at IS NULL RETURNING family_id",
        )
        .bind(subject)
        .bind(resource)
        .bind(at)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let mut families: Vec<String> = sqlx::query_scalar(
            "SELECT family_id FROM oauth_codes WHERE subject = $1 AND resource = $2
             UNION SELECT family_id FROM oauth_tokens WHERE subject = $1 AND resource = $2",
        )
        .bind(subject)
        .bind(resource)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        families.sort();
        let mut revoked = Revoked { codes: spent.len() as u64, ..Revoked::default() };
        for family in &families {
            if !lock_family(&mut tx, family).await? {
                revoked.families += 1;
            }
            revoked.tokens += revoke_family_in(&mut tx, family, at).await?;
        }
        tx.commit().await.map_err(db)?;
        Ok(revoked)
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
            "DELETE FROM oauth_clients WHERE last_connected_at IS NULL AND created_at < $1
               AND NOT EXISTS (SELECT 1 FROM oauth_codes c WHERE c.client_id = oauth_clients.client_id)",
        )
        .bind(before)
        .execute(&mut *tx)
        .await
        .map_err(db)?
        .rows_affected();
        sqlx::query(
            "DELETE FROM oauth_families f WHERE NOT EXISTS (SELECT 1 FROM oauth_tokens t WHERE t.family_id = f.family_id)
               AND NOT EXISTS (SELECT 1 FROM oauth_codes c WHERE c.family_id = f.family_id)",
        )
        .execute(&mut *tx)
        .await
        .map_err(db)?;
        tx.commit().await.map_err(db)?;
        Ok(Swept { codes, tokens, clients })
    }
}

impl PostgresStorage {
    async fn disconnect_where(&self, subject: &str, client_id: Option<&str>, at: DateTime<Utc>) -> Result<u64> {
        let mut tx = self.pool.begin().await.map_err(db)?;
        // Codes, then families, then tokens: the same order as an exchange.
        let mut families: Vec<String> = sqlx::query_scalar(
            "UPDATE oauth_codes SET used_at = COALESCE(used_at, $3)
             WHERE subject = $1 AND ($2::text IS NULL OR client_id = $2) RETURNING family_id",
        )
        .bind(subject)
        .bind(client_id)
        .bind(at)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        let from_tokens: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT family_id FROM oauth_tokens WHERE subject = $1 AND ($2::text IS NULL OR client_id = $2)",
        )
        .bind(subject)
        .bind(client_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db)?;
        families.extend(from_tokens);
        families.sort();
        families.dedup();
        let mut n = 0;
        for family in &families {
            n += revoke_family_in(&mut tx, family, at).await?;
        }
        tx.commit().await.map_err(db)?;
        Ok(n)
    }
}

/// Takes the family's row lock (creating the row), and says whether the family is revoked.
async fn lock_family(tx: &mut PgConnection, family: &str) -> Result<bool> {
    sqlx::query_scalar(
        "INSERT INTO oauth_families (family_id) VALUES ($1)
         ON CONFLICT (family_id) DO UPDATE SET family_id = EXCLUDED.family_id
         RETURNING revoked_at IS NOT NULL",
    )
    .bind(family)
    .fetch_one(tx)
    .await
    .map_err(db)
}

/// Marks the family revoked (under its row lock) and revokes its live tokens.
async fn revoke_family_in(tx: &mut PgConnection, family: &str, at: DateTime<Utc>) -> Result<u64> {
    sqlx::query(
        "INSERT INTO oauth_families (family_id, revoked_at) VALUES ($1, $2)
         ON CONFLICT (family_id) DO UPDATE SET revoked_at = COALESCE(oauth_families.revoked_at, EXCLUDED.revoked_at)",
    )
    .bind(family)
    .bind(at)
    .execute(&mut *tx)
    .await
    .map_err(db)?;
    let r = sqlx::query("UPDATE oauth_tokens SET revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL")
        .bind(family)
        .bind(at)
        .execute(&mut *tx)
        .await
        .map_err(db)?;
    Ok(r.rows_affected())
}

async fn insert_tokens(tx: &mut PgConnection, family: &str, code_hash: Option<&str>, t: &NewTokens) -> Result<()> {
    sqlx::query(
        "INSERT INTO oauth_tokens (family_id, code_hash, client_id, subject, access_hash, refresh_hash, resource,
           scope, created_at, access_expires_at, refresh_expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
    )
    .bind(family)
    .bind(code_hash)
    .bind(&t.client_id)
    .bind(&t.subject)
    .bind(&t.access_hash)
    .bind(&t.refresh_hash)
    .bind(&t.resource)
    .bind(&t.scope)
    .bind(t.created_at)
    .bind(t.access_expires_at)
    .bind(t.refresh_expires_at)
    .execute(tx)
    .await
    .map_err(db)?;
    Ok(())
}
