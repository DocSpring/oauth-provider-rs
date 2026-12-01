//! Making and recognising secrets: codes, access and refresh tokens, client secrets, and PKCE.
//!
//! - Every secret is stored as its SHA-256 (`digest`), never as itself.
//! - Access tokens, refresh tokens and client secrets start with a prefix (`Prefixes`), so a secret scanner can match
//!   them and the bearer middleware can tell them apart without a lookup. Give each product its own prefixes.

use base64::Engine;
use rand::Rng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// The random part of a token or secret, in letters and digits (about 238 bits).
pub const SECRET_CHARS: usize = 40;
/// An authorization code's length, in letters and digits.
pub const CODE_CHARS: usize = 43;

/// The SHA-256 of a secret, in lowercase hex: how codes, tokens and client secrets are stored.
#[must_use]
pub fn digest(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// Whether two digests match, in constant time.
#[must_use]
pub fn digests_match(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// `n` random letters and digits.
#[must_use]
pub fn random_alnum(n: usize) -> String {
    rand::rng().sample_iter(&rand::distr::Alphanumeric).take(n).map(char::from).collect()
}

/// `n` random lowercase letters and digits: public ids, which people read and compare.
#[must_use]
pub fn random_lower(n: usize) -> String {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut rng = rand::rng();
    (0..n).map(|_| char::from(CHARS[rng.random_range(0..CHARS.len())])).collect()
}

/// The prefixes of the secrets the server issues. A scanner's pattern for the defaults:
/// `(oat|ort|ocs)_[A-Za-z0-9]{40}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prefixes {
    /// Access tokens: `oat_` by default.
    pub access: String,
    /// Refresh tokens: `ort_` by default.
    pub refresh: String,
    /// Client secrets: `ocs_` by default.
    pub client_secret: String,
}

impl Default for Prefixes {
    fn default() -> Self {
        Self { access: "oat_".into(), refresh: "ort_".into(), client_secret: "ocs_".into() }
    }
}

/// What a bearer token is, from its shape alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// An access token.
    Access,
    /// A refresh token.
    Refresh,
    /// Not one this server issued: perhaps the app's own kind of token.
    Other,
}

impl Prefixes {
    /// A new access token.
    #[must_use]
    pub fn new_access(&self) -> String {
        format!("{}{}", self.access, random_alnum(SECRET_CHARS))
    }

    /// A new refresh token.
    #[must_use]
    pub fn new_refresh(&self) -> String {
        format!("{}{}", self.refresh, random_alnum(SECRET_CHARS))
    }

    /// A new client secret.
    #[must_use]
    pub fn new_client_secret(&self) -> String {
        format!("{}{}", self.client_secret, random_alnum(SECRET_CHARS))
    }

    /// What `token` is, by its prefix and length.
    #[must_use]
    pub fn kind(&self, token: &str) -> Kind {
        let shaped = |prefix: &str| {
            token
                .strip_prefix(prefix)
                .is_some_and(|s| s.len() == SECRET_CHARS && s.bytes().all(|b| b.is_ascii_alphanumeric()))
        };
        if shaped(&self.access) {
            Kind::Access
        } else if shaped(&self.refresh) {
            Kind::Refresh
        } else {
            Kind::Other
        }
    }
}

/// A new authorization code.
#[must_use]
pub fn new_code() -> String {
    random_alnum(CODE_CHARS)
}

/// The S256 PKCE challenge for a verifier: base64url (no padding) of its SHA-256 (RFC 7636, section 4.2).
#[must_use]
pub fn pkce_challenge(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Whether a PKCE verifier has the form RFC 7636 gives it: 43 to 128 unreserved characters.
#[must_use]
pub fn verifier_ok(v: &str) -> bool {
    (43..=128).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

/// Whether a PKCE challenge is an S256 one: 43 base64url characters.
#[must_use]
pub fn challenge_ok(c: &str) -> bool {
    c.len() == 43 && c.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Whether `verifier` is the one `challenge` was made from, in constant time.
#[must_use]
pub fn pkce_matches(verifier: &str, challenge: &str) -> bool {
    bool::from(pkce_challenge(verifier).as_bytes().ct_eq(challenge.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_are_told_apart_by_their_shape() {
        let p = Prefixes::default();
        assert_eq!(p.kind(&p.new_access()), Kind::Access);
        assert_eq!(p.kind(&p.new_refresh()), Kind::Refresh);
        assert_eq!(p.kind(&format!("{}x", p.new_access())), Kind::Other);
        assert_eq!(p.kind("vci_something"), Kind::Other);
        assert_eq!(p.kind(""), Kind::Other);
        assert!(p.new_client_secret().starts_with("ocs_"));
        assert_ne!(p.new_access(), p.new_access());
    }

    #[test]
    fn pkce_follows_rfc_7636() {
        // RFC 7636, appendix B.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert!(pkce_matches(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        ));
        assert!(verifier_ok(&"a".repeat(43)));
        assert!(verifier_ok(&format!("{}-._~", "Z9".repeat(30))));
        assert!(!verifier_ok(&"a".repeat(42)));
        assert!(!verifier_ok(&"a".repeat(129)));
        assert!(!verifier_ok(&format!("{} ", "a".repeat(43))));
        assert!(challenge_ok(&pkce_challenge(&"a".repeat(43))));
        assert!(!challenge_ok("short"));
        assert!(!challenge_ok(&"+".repeat(43)));
    }

    #[test]
    fn digests_are_hex_sha256() {
        assert_eq!(digest("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(digests_match(&digest("x"), &digest("x")));
        assert!(!digests_match(&digest("x"), &digest("y")));
    }
}
