//! Resource indicators (RFC 8707): every token is bound to the resource it was issued for, such as
//! `https://mcp.example.com/mcp`, and works nowhere else.

use url::Url;

/// Whether `given` names `resource`: the same URL, ignoring the case of the scheme and host, a default port and a
/// trailing slash, as the MCP spec asks servers to accept. A query, fragment or credentials never match.
#[must_use]
pub fn same(given: &str, resource: &str) -> bool {
    let (Ok(a), Ok(b)) = (Url::parse(given.trim()), Url::parse(resource)) else {
        return false;
    };
    a.fragment().is_none()
        && a.query().is_none()
        && a.username().is_empty()
        && a.password().is_none()
        && a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
        && a.path().trim_end_matches('/') == b.path().trim_end_matches('/')
}

/// The resource among `resources` that `given` names.
#[must_use]
pub fn find<'a>(given: &str, resources: &'a [String]) -> Option<&'a str> {
    resources.iter().find(|r| same(given, r)).map(String::as_str)
}

/// The protected resource metadata URL for a resource (RFC 9728, section 3.1): the well-known path inserted between
/// its origin and its path. `https://mcp.example.com/mcp` gives
/// `https://mcp.example.com/.well-known/oauth-protected-resource/mcp`.
#[must_use]
pub fn metadata_url(resource: &str) -> String {
    match Url::parse(resource) {
        Ok(u) => {
            let origin = u.origin().ascii_serialization();
            let path = u.path().trim_end_matches('/');
            format!("{origin}/.well-known/oauth-protected-resource{path}")
        }
        Err(_) => format!("{}/.well-known/oauth-protected-resource", resource.trim_end_matches('/')),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_resource_matches_ignoring_case_ports_and_a_trailing_slash() {
        let r = "https://mcp.example.com/mcp";
        for ok in [
            "https://mcp.example.com/mcp",
            "HTTPS://MCP.Example.COM/mcp",
            "https://mcp.example.com/mcp/",
            "https://mcp.example.com:443/mcp",
        ] {
            assert!(same(ok, r), "{ok}");
        }
        for bad in [
            "https://mcp.example.com",
            "https://mcp.example.com/mcp#x",
            "https://evil.example/mcp",
            "http://mcp.example.com/mcp",
            "https://mcp.example.com/mcp?x=1",
            "https://mcp.example.com/MCP",
            "https://u@mcp.example.com/mcp",
            "mcp",
            "",
        ] {
            assert!(!same(bad, r), "{bad}");
        }
        let list = vec![r.to_string(), "https://api.example.com/".to_string()];
        assert_eq!(find("https://api.example.com", &list), Some("https://api.example.com/"));
        assert_eq!(find("https://other.example", &list), None);
    }

    #[test]
    fn metadata_urls_insert_the_well_known_path() {
        assert_eq!(
            metadata_url("https://mcp.example.com/mcp"),
            "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
        );
        assert_eq!(
            metadata_url("https://api.example.com/"),
            "https://api.example.com/.well-known/oauth-protected-resource"
        );
        assert_eq!(
            metadata_url("http://localhost:5150/mcp"),
            "http://localhost:5150/.well-known/oauth-protected-resource/mcp"
        );
    }
}
