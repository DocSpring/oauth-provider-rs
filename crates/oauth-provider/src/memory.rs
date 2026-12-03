//! An in-memory `Storage`: for tests, examples and single-process prototypes. Everything is lost when the process
//! exits. One lock guards everything, so every method is atomic. It's the reference for what the conformance suite
//! expects.

use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, PoisonError};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};

use crate::clients::Client;
use crate::storage::{
    Access, Code, Connection, Exchange, NewCode, NewTokens, Result, Revoked, Rotation, Storage, StorageError, Swept,
    Tokens,
};

#[derive(Debug, Clone)]
struct TokenRow {
    t: NewTokens,
    code_hash: Option<String>,
    refreshed_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Default)]
struct State {
    clients: HashMap<String, Client>,
    codes: HashMap<String, Code>,
    tokens: Vec<TokenRow>,
    revoked_families: HashSet<String>,
}

impl State {
    fn revoke_family(&mut self, family_id: &str, at: DateTime<Utc>) -> u64 {
        self.revoked_families.insert(family_id.to_string());
        let mut n = 0;
        for r in self.tokens.iter_mut().filter(|r| r.revoked_at.is_none() && r.t.family_id == family_id) {
            r.revoked_at = Some(at);
            n += 1;
        }
        n
    }

    fn push(&mut self, t: &NewTokens, code_hash: Option<String>) {
        self.tokens.push(TokenRow {
            t: t.clone(),
            code_hash,
            refreshed_at: None,
            revoked_at: None,
            last_used_at: None,
        });
    }

    fn disconnect(&mut self, at: DateTime<Utc>, pick: impl Fn(&str, &str) -> bool) -> u64 {
        for c in self.codes.values_mut().filter(|c| pick(&c.subject, &c.client_id)) {
            c.used = true;
        }
        let families: HashSet<String> = self
            .tokens
            .iter()
            .filter(|r| pick(&r.t.subject, &r.t.client_id))
            .map(|r| r.t.family_id.clone())
            .chain(self.codes.values().filter(|c| pick(&c.subject, &c.client_id)).map(|c| c.family_id.clone()))
            .collect();
        families.iter().map(|f| self.revoke_family(f, at)).sum()
    }

    fn disconnect_resource(&mut self, subject: &str, resource: &str, at: DateTime<Utc>) -> Revoked {
        let mut revoked = Revoked::default();
        let mut families: HashSet<String> = HashSet::new();
        for c in self.codes.values_mut().filter(|c| c.subject == subject && c.resource == resource) {
            if !c.used {
                c.used = true;
                revoked.codes += 1;
            }
            families.insert(c.family_id.clone());
        }
        families.extend(
            self.tokens
                .iter()
                .filter(|r| r.t.subject == subject && r.t.resource == resource)
                .map(|r| r.t.family_id.clone()),
        );
        for f in &families {
            if !self.revoked_families.contains(f) {
                revoked.families += 1;
            }
            revoked.tokens += self.revoke_family(f, at);
        }
        revoked
    }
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
            s.codes.insert(
                code.code_hash.clone(),
                Code {
                    code_hash: code.code_hash.clone(),
                    family_id: code.family_id.clone(),
                    client_id: code.client_id.clone(),
                    subject: code.subject.clone(),
                    redirect_uri: code.redirect_uri.clone(),
                    code_challenge: code.code_challenge.clone(),
                    resource: code.resource.clone(),
                    scope: code.scope.clone(),
                    expires_at: code.expires_at,
                    used: false,
                },
            );
        });
        Ok(())
    }

    async fn code(&self, code_hash: &str) -> Result<Option<Code>> {
        Ok(self.with(|s| s.codes.get(code_hash).cloned()))
    }

    async fn exchange_code(&self, code_hash: &str, at: DateTime<Utc>, tokens: &NewTokens) -> Result<Exchange> {
        Ok(self.with(|s| {
            let Some(code) = s.codes.get_mut(code_hash) else { return Exchange::Unknown };
            let was_used = code.used;
            code.used = true;
            let family = code.family_id.clone();
            if was_used || s.revoked_families.contains(&family) {
                s.revoke_family(&family, at);
                return Exchange::Replayed;
            }
            s.push(&NewTokens { family_id: family, ..tokens.clone() }, Some(code_hash.to_string()));
            Exchange::Issued
        }))
    }

    async fn refresh_tokens(&self, refresh_hash: &str) -> Result<Option<Tokens>> {
        Ok(self.with(|s| {
            s.tokens.iter().find(|r| r.t.refresh_hash == refresh_hash).map(|r| Tokens {
                family_id: r.t.family_id.clone(),
                client_id: r.t.client_id.clone(),
                subject: r.t.subject.clone(),
                resource: r.t.resource.clone(),
                scope: r.t.scope.clone(),
                refresh_expires_at: r.t.refresh_expires_at,
                refreshed_at: r.refreshed_at,
                revoked_at: r.revoked_at,
            })
        }))
    }

    async fn rotate(&self, refresh_hash: &str, at: DateTime<Utc>, successor: &NewTokens) -> Result<Rotation> {
        Ok(self.with(|s| {
            let Some(i) = s.tokens.iter().position(|r| r.t.refresh_hash == refresh_hash) else {
                return Rotation::Unknown;
            };
            let family = s.tokens[i].t.family_id.clone();
            if s.tokens[i].refreshed_at.is_some() {
                s.revoke_family(&family, at);
                return Rotation::Reused;
            }
            let r = &s.tokens[i];
            if r.revoked_at.is_some() || r.t.refresh_expires_at <= at || s.revoked_families.contains(&family) {
                return Rotation::Dead;
            }
            let r = &mut s.tokens[i];
            r.refreshed_at = Some(at);
            r.revoked_at = Some(at);
            s.push(&NewTokens { family_id: family, ..successor.clone() }, None);
            Rotation::Rotated
        }))
    }

    async fn revoke_family(&self, family_id: &str, at: DateTime<Utc>) -> Result<u64> {
        Ok(self.with(|s| s.revoke_family(family_id, at)))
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
            let live: HashSet<&str> = s
                .tokens
                .iter()
                .filter(|r| r.t.subject == subject && r.revoked_at.is_none() && r.t.refresh_expires_at > at)
                .map(|r| r.t.family_id.as_str())
                .collect();
            type Agg = (DateTime<Utc>, DateTime<Utc>, Option<DateTime<Utc>>);
            let mut by_client: HashMap<&str, Agg> = HashMap::new();
            for r in s.tokens.iter().filter(|r| r.t.subject == subject && live.contains(r.t.family_id.as_str())) {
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
        Ok(self.with(|s| s.disconnect(at, |sub, cid| sub == subject && cid == client_id)))
    }

    async fn disconnect_all(&self, subject: &str, at: DateTime<Utc>) -> Result<u64> {
        Ok(self.with(|s| s.disconnect(at, |sub, _| sub == subject)))
    }

    async fn disconnect_resource(&self, subject: &str, resource: &str, at: DateTime<Utc>) -> Result<Revoked> {
        Ok(self.with(|s| s.disconnect_resource(subject, resource, at)))
    }

    async fn sweep(&self, before: DateTime<Utc>) -> Result<Swept> {
        Ok(self.with(|s| {
            let n = s.tokens.len();
            s.tokens.retain(|r| r.t.refresh_expires_at >= before);
            let tokens = (n - s.tokens.len()) as u64;
            let live_codes: HashSet<String> =
                s.tokens.iter().filter(|r| r.revoked_at.is_none()).filter_map(|r| r.code_hash.clone()).collect();
            let n = s.codes.len();
            s.codes.retain(|h, c| c.expires_at >= before || live_codes.contains(h));
            let codes = (n - s.codes.len()) as u64;
            let n = s.clients.len();
            s.clients.retain(|_, c| !(c.last_connected_at.is_none() && c.created_at < before));
            let clients = (n - s.clients.len()) as u64;
            let families: HashSet<&str> = s
                .tokens
                .iter()
                .map(|r| r.t.family_id.as_str())
                .chain(s.codes.values().map(|c| c.family_id.as_str()))
                .collect();
            let keep: HashSet<String> =
                s.revoked_families.iter().filter(|f| families.contains(f.as_str())).cloned().collect();
            s.revoked_families = keep;
            Swept { codes, tokens, clients }
        }))
    }
}
