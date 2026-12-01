//! An in-memory `Storage`: for tests, examples and single-process prototypes. Everything is lost when the process
//! exits. It's the reference for what the conformance suite expects.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};

use crate::clients::{Client, Registration};
use crate::storage::{
    Access, Code, Connection, Consumed, NewCode, NewTokens, Result, Storage, StorageError, Swept, Tokens,
};

#[derive(Debug, Clone)]
struct CodeRow {
    code: Code,
    used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone)]
struct TokenRow {
    t: NewTokens,
    refreshed_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Default)]
struct State {
    clients: HashMap<String, Client>,
    codes: HashMap<String, CodeRow>,
    tokens: Vec<TokenRow>,
}

/// An in-memory `Storage`.
#[derive(Debug, Default)]
pub struct MemoryStorage {
    state: Mutex<State>,
}

impl MemoryStorage {
    /// An empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

fn revoke(rows: &mut [TokenRow], at: DateTime<Utc>, pick: impl Fn(&TokenRow) -> bool) -> u64 {
    let mut n = 0;
    for r in rows.iter_mut().filter(|r| r.revoked_at.is_none() && pick(r)) {
        r.revoked_at = Some(at);
        n += 1;
    }
    n
}

#[async_trait]
impl Storage for MemoryStorage {
    async fn client(&self, client_id: &str) -> Result<Option<Client>> {
        Ok(self.with(|s| s.clients.get(client_id).cloned()))
    }

    async fn insert_client(&self, client: &Client) -> Result<()> {
        self.with(|s| {
            if s.clients.contains_key(&client.client_id) {
                return Err(StorageError::msg(format!("client {} exists", client.client_id)));
            }
            s.clients.insert(client.client_id.clone(), client.clone());
            Ok(())
        })
    }

    async fn upsert_client(&self, client: &Client) -> Result<Client> {
        Ok(self.with(|s| {
            let stored = match s.clients.get(&client.client_id) {
                Some(old) => {
                    Client { created_at: old.created_at, last_connected_at: old.last_connected_at, ..client.clone() }
                }
                None => client.clone(),
            };
            s.clients.insert(stored.client_id.clone(), stored.clone());
            stored
        }))
    }

    async fn client_connected(&self, client_id: &str, at: DateTime<Utc>) -> Result<()> {
        self.with(|s| {
            if let Some(c) = s.clients.get_mut(client_id) {
                c.last_connected_at = Some(at);
            }
        });
        Ok(())
    }

    async fn insert_code(&self, code: &NewCode) -> Result<()> {
        self.with(|s| {
            let row = CodeRow {
                code: Code {
                    code_hash: code.code_hash.clone(),
                    client_id: code.client_id.clone(),
                    subject: code.subject.clone(),
                    redirect_uri: code.redirect_uri.clone(),
                    code_challenge: code.code_challenge.clone(),
                    resource: code.resource.clone(),
                    scope: code.scope.clone(),
                    expires_at: code.expires_at,
                },
                used_at: None,
            };
            s.codes.insert(code.code_hash.clone(), row);
        });
        Ok(())
    }

    async fn consume_code(&self, code_hash: &str, at: DateTime<Utc>) -> Result<Option<Consumed>> {
        Ok(self.with(|s| {
            let row = s.codes.get_mut(code_hash)?;
            let was_used = row.used_at.is_some();
            row.used_at.get_or_insert(at);
            Some(Consumed { code: row.code.clone(), was_used })
        }))
    }

    async fn insert_tokens(&self, tokens: &NewTokens) -> Result<()> {
        self.with(|s| {
            s.tokens.push(TokenRow { t: tokens.clone(), refreshed_at: None, revoked_at: None, last_used_at: None });
        });
        Ok(())
    }

    async fn rotate_refresh(&self, refresh_hash: &str, at: DateTime<Utc>) -> Result<Option<Tokens>> {
        Ok(self.with(|s| {
            let row = s.tokens.iter_mut().find(|r| r.t.refresh_hash == refresh_hash)?;
            let before = Tokens {
                family_id: row.t.family_id.clone(),
                client_id: row.t.client_id.clone(),
                subject: row.t.subject.clone(),
                resource: row.t.resource.clone(),
                scope: row.t.scope.clone(),
                refresh_expires_at: row.t.refresh_expires_at,
                refreshed_at: row.refreshed_at,
                revoked_at: row.revoked_at,
            };
            row.refreshed_at.get_or_insert(at);
            row.revoked_at.get_or_insert(at);
            Some(before)
        }))
    }

    async fn revoke_family(&self, family_id: &str, at: DateTime<Utc>) -> Result<u64> {
        Ok(self.with(|s| revoke(&mut s.tokens, at, |r| r.t.family_id == family_id)))
    }

    async fn revoke_code_families(&self, code_hash: &str, at: DateTime<Utc>) -> Result<u64> {
        Ok(self.with(|s| {
            let families: Vec<String> = s
                .tokens
                .iter()
                .filter(|r| r.t.code_hash.as_deref() == Some(code_hash))
                .map(|r| r.t.family_id.clone())
                .collect();
            revoke(&mut s.tokens, at, |r| families.contains(&r.t.family_id))
        }))
    }

    async fn family_of(&self, token_hash: &str, client_id: &str) -> Result<Option<String>> {
        Ok(self.with(|s| {
            s.tokens
                .iter()
                .find(|r| {
                    (r.t.access_hash == token_hash || r.t.refresh_hash == token_hash) && r.t.client_id == client_id
                })
                .map(|r| r.t.family_id.clone())
        }))
    }

    async fn access(&self, access_hash: &str, at: DateTime<Utc>) -> Result<Option<Access>> {
        Ok(self.with(|s| {
            let row = s
                .tokens
                .iter_mut()
                .find(|r| r.t.access_hash == access_hash && r.revoked_at.is_none() && r.t.access_expires_at > at)?;
            if row.last_used_at.is_none_or(|u| u < at - Duration::minutes(1)) {
                row.last_used_at = Some(at);
            }
            Some(Access {
                family_id: row.t.family_id.clone(),
                client_id: row.t.client_id.clone(),
                subject: row.t.subject.clone(),
                resource: row.t.resource.clone(),
                scope: row.t.scope.clone(),
                expires_at: row.t.access_expires_at,
            })
        }))
    }

    async fn connections(&self, subject: &str, at: DateTime<Utc>) -> Result<Vec<Connection>> {
        Ok(self.with(|s| {
            let live: Vec<&str> = s
                .tokens
                .iter()
                .filter(|r| r.t.subject == subject && r.revoked_at.is_none() && r.t.refresh_expires_at > at)
                .map(|r| r.t.family_id.as_str())
                .collect();
            let mut by_client: HashMap<&str, (DateTime<Utc>, DateTime<Utc>, Option<DateTime<Utc>>)> = HashMap::new();
            for r in s.tokens.iter().filter(|r| r.t.subject == subject && live.contains(&r.t.family_id.as_str())) {
                let e = by_client.entry(r.t.client_id.as_str()).or_insert((r.t.created_at, r.t.created_at, None));
                e.0 = e.0.min(r.t.created_at);
                e.1 = e.1.max(r.t.created_at);
                e.2 = e.2.max(r.last_used_at);
            }
            let mut out: Vec<(DateTime<Utc>, Connection)> = by_client
                .into_iter()
                .map(|(client_id, (first, latest, used))| {
                    let name = s.clients.get(client_id).map_or_else(|| client_id.to_string(), |c| c.name.clone());
                    (
                        latest,
                        Connection { client_id: client_id.to_string(), name, connected_at: first, last_used_at: used },
                    )
                })
                .collect();
            out.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.client_id.cmp(&b.1.client_id)));
            out.into_iter().map(|(_, c)| c).collect()
        }))
    }

    async fn disconnect(&self, subject: &str, client_id: &str, at: DateTime<Utc>) -> Result<u64> {
        Ok(self.with(|s| {
            for c in s.codes.values_mut().filter(|c| c.code.subject == subject && c.code.client_id == client_id) {
                c.used_at.get_or_insert(at);
            }
            revoke(&mut s.tokens, at, |r| r.t.subject == subject && r.t.client_id == client_id)
        }))
    }

    async fn disconnect_all(&self, subject: &str, at: DateTime<Utc>) -> Result<u64> {
        Ok(self.with(|s| {
            for c in s.codes.values_mut().filter(|c| c.code.subject == subject) {
                c.used_at.get_or_insert(at);
            }
            revoke(&mut s.tokens, at, |r| r.t.subject == subject)
        }))
    }

    async fn sweep(&self, before: DateTime<Utc>) -> Result<Swept> {
        Ok(self.with(|s| {
            let n = s.tokens.len();
            s.tokens.retain(|r| r.t.refresh_expires_at >= before);
            let tokens = (n - s.tokens.len()) as u64;
            let n = s.codes.len();
            let live_codes: Vec<String> =
                s.tokens.iter().filter(|r| r.revoked_at.is_none()).filter_map(|r| r.t.code_hash.clone()).collect();
            s.codes.retain(|h, c| c.code.expires_at >= before || live_codes.contains(h));
            let codes = (n - s.codes.len()) as u64;
            let n = s.clients.len();
            s.clients.retain(|_, c| {
                !(c.registration == Registration::Dynamic && c.last_connected_at.is_none() && c.created_at < before)
            });
            let clients = (n - s.clients.len()) as u64;
            Swept { codes, tokens, clients }
        }))
    }
}
