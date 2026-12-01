//! Fetching client ID metadata documents from the internet without letting a URL reach your own network.
//!
//! Anyone can start an authorization with any URL as its `client_id`, so the fetch is an SSRF risk. `HttpDocuments`:
//!
//! - fetches only `https` URLs on port 443 or 8443, with no user name or password;
//! - refuses local names (`localhost`, `*.local`, `*.internal`, `*.home.arpa`), judged by the host the URL parser
//!   found, never by matching the URL's text;
//! - refuses addresses that aren't on the public internet (`is_public`), whether the URL names one or a name resolves
//!   to one. Its DNS resolver drops those addresses before the connection is made, so the connection goes to an
//!   address that was checked, with no window for DNS rebinding between the check and the connect;
//! - follows no redirects, reads at most `MAX_DOCUMENT_BYTES`, and gives up after 10 seconds (5 to connect);
//! - sends no cookies or credentials, ignores proxies named in the environment, and verifies TLS certificates.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use oauth_provider::Documents;
use oauth_provider::clients::MAX_DOCUMENT_BYTES;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use url::{Host, Url};

/// Why a document couldn't be fetched.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// The URL isn't one this fetcher will fetch.
    #[error("{0}")]
    Refused(String),
    /// The network, the server or the body was the problem.
    #[error("{0}")]
    Failed(String),
}

/// Whether an address is on the public internet. Refuses, for IPv4: 0.0.0.0/8, 10/8, 172.16/12 and 192.168/16
/// (private), 127/8 (loopback), 169.254/16 (link-local, with cloud metadata services at 169.254.169.254), 100.64/10
/// (carrier-grade NAT, which Tailscale uses), 192.0.0/24, the documentation ranges, 192.88.99/24, 198.18/15, multicast,
/// 240/4 and broadcast. For IPv6: everything outside 2000::/3, 2001::/23 and the documentation ranges; mapped
/// (`::ffff:0:0/96`), NAT64 (`64:ff9b::/96`) and 6to4 (`2002::/16`) addresses are judged by the IPv4 address in them.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || (a == 100 && (64..128).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 240)
}

fn embedded_v4(high: u16, low: u16) -> Ipv4Addr {
    Ipv4Addr::from((u32::from(high) << 16) | u32::from(low))
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let s = ip.segments();
    if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return is_public_v4(embedded_v4(s[6], s[7]));
    }
    if s[0] == 0x2002 {
        return is_public_v4(embedded_v4(s[1], s[2]));
    }
    !((s[0] & 0xe000) != 0x2000 // outside global unicast
        || (s[0] == 0x2001 && s[1] < 0x0200) // 2001::/23
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x3fff && s[1] < 0x1000)) // documentation
}

fn is_local_name(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    h == "localhost" || [".localhost", ".local", ".internal", ".home.arpa"].iter().any(|s| h.ends_with(s))
}

/// Why a URL won't be fetched, before any connection.
fn refusal(url: &Url) -> Option<String> {
    if url.scheme() != "https" {
        return Some("only https URLs are fetched".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Some("URLs with a user name or password aren't fetched".into());
    }
    if !matches!(url.port_or_known_default(), Some(443 | 8443)) {
        return Some("only ports 443 and 8443 are fetched".into());
    }
    match url.host() {
        None => Some("the URL has no host".into()),
        Some(Host::Domain(d)) if is_local_name(d) => Some(format!("{d} is a local name")),
        Some(Host::Ipv4(ip)) if !is_public(IpAddr::V4(ip)) => Some(format!("{ip} isn't a public address")),
        Some(Host::Ipv6(ip)) if !is_public(IpAddr::V6(ip)) => Some(format!("{ip} isn't a public address")),
        Some(_) => None,
    }
}

/// Resolves a name and keeps only public addresses, so reqwest connects only to checked addresses.
struct PublicResolver;

impl Resolve for PublicResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let host = name.as_str().to_string();
            let found: Vec<IpAddr> = tokio::net::lookup_host((host.as_str(), 0)).await?.map(|a| a.ip()).collect();
            let allowed: Vec<SocketAddr> =
                found.iter().copied().filter(|ip| is_public(*ip)).map(|ip| SocketAddr::new(ip, 0)).collect();
            if allowed.is_empty() {
                let why =
                    if found.is_empty() { "doesn't resolve" } else { "resolves only to addresses that aren't public" };
                return Err(format!("{host} {why}").into());
            }
            Ok(Box::new(allowed.into_iter()) as Addrs)
        })
    }
}

/// Fetches client ID metadata documents from the internet, safely (see the module docs).
#[derive(Clone)]
pub struct HttpDocuments {
    client: reqwest::Client,
}

impl std::fmt::Debug for HttpDocuments {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HttpDocuments")
    }
}

impl HttpDocuments {
    /// A fetcher.
    ///
    /// # Errors
    /// The HTTP client can't be built (no TLS backend).
    pub fn new() -> Result<Self, FetchError> {
        let client = reqwest::Client::builder()
            .dns_resolver(Arc::new(PublicResolver))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("oauth-provider/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| FetchError::Failed(e.to_string()))?;
        Ok(Self { client })
    }

    /// Fetches a document's body.
    ///
    /// # Errors
    /// A refused URL, a failed connection, a status other than 200, or a body over `MAX_DOCUMENT_BYTES`.
    pub async fn fetch(&self, url: &str) -> Result<Vec<u8>, FetchError> {
        let url = Url::parse(url).map_err(|e| FetchError::Refused(e.to_string()))?;
        if let Some(why) = refusal(&url) {
            return Err(FetchError::Refused(why));
        }
        let mut res = self
            .client
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| FetchError::Failed(e.to_string()))?;
        if res.status() != reqwest::StatusCode::OK {
            return Err(FetchError::Failed(format!("HTTP {}", res.status().as_u16())));
        }
        if res.content_length().is_some_and(|n| n > MAX_DOCUMENT_BYTES as u64) {
            return Err(FetchError::Failed("the document is too large".into()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(|e| FetchError::Failed(e.to_string()))? {
            if body.len() + chunk.len() > MAX_DOCUMENT_BYTES {
                return Err(FetchError::Failed("the document is too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

#[async_trait]
impl Documents for HttpDocuments {
    async fn get(&self, url: &str) -> Result<Vec<u8>, String> {
        self.fetch(url).await.map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses_are_public() {
        for ip in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8", "64:ff9b::808:808"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.100.1.1",
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.1",
            "198.18.0.1",
            "192.0.2.1",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "2001:db8::1",
            "ff02::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn urls_are_refused_before_connecting() {
        let refused = |u: &str| refusal(&Url::parse(u).unwrap());
        assert_eq!(refused("https://claude.ai/oauth/mcp-oauth-client-metadata"), None);
        assert_eq!(refused("https://app.example:8443/c.json"), None);
        for bad in [
            "http://claude.ai/x",
            "https://user:pw@claude.ai/x",
            "https://claude.ai:22/x",
            "https://localhost/x",
            "https://printer.local/x",
            "https://db.internal/x",
            "https://nas.home.arpa/x",
            "https://127.0.0.1/x",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/x",
            "https://[::ffff:10.0.0.1]/x",
        ] {
            assert!(refused(bad).is_some(), "{bad}");
        }
    }

    #[tokio::test]
    async fn the_resolver_drops_addresses_that_arent_public() {
        // `localhost` resolves on every machine, to loopback addresses only.
        let name: Name = "localhost".parse().unwrap();
        let err = PublicResolver.resolve(name).await.err().expect("refused");
        assert!(err.to_string().contains("aren't public"), "{err}");
    }

    #[tokio::test]
    async fn a_local_name_is_refused_before_resolving() {
        let docs = HttpDocuments::new().unwrap();
        let err = docs.fetch("https://localhost.:443/x").await.unwrap_err();
        assert!(matches!(err, FetchError::Refused(_)), "{err}");
    }
}
