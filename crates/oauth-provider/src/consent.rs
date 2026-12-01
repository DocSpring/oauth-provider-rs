//! What a consent page should say about the app asking to connect. The crate decides; your app renders.
//!
//! - A known app (`Config::known_clients`, its metadata document served from its own domain) is `Verified`, whatever
//!   its redirect: a loopback redirect is how a native app (Claude Code, Codex, VS Code) gets its code, and the code
//!   is useless without the PKCE verifier that the app that started the flow holds.
//! - Any other app is `Unreviewed`: the page should say so and where its name comes from, and ask the person to
//!   approve only if they started connecting it themselves (someone else's link is the consent phishing attack).
//! - An unreviewed app named like a known app or a protected name (`crate::names::lookalike_of`) is a `Lookalike`:
//!   the page should tell the person to cancel.

use url::Url;

use crate::clients::{self, Client, Destination};
use crate::config::Config;
use crate::names;

/// Who the app is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// A known app. `source` is the host its details come from.
    Verified {
        /// The host its details come from.
        source: String,
    },
    /// Not reviewed. `source` is the host of its metadata document, or `None` for a registered app (it named itself).
    Unreviewed {
        /// The host of its metadata document, or `None` for a registered app.
        source: Option<String>,
    },
    /// Not reviewed, and named like `of`.
    Lookalike {
        /// The protected name it looks like.
        of: String,
        /// The host its details come from.
        source: Option<String>,
    },
}

/// What the consent page should show.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Screen {
    /// Who the app is.
    pub verdict: Verdict,
    /// Where approving or cancelling sends the person.
    pub destination: Destination,
}

/// The facts for an app and the redirect URI the request will use (already checked against the app's).
#[must_use]
pub fn screen(config: &Config, client: &Client, redirect_uri: &str) -> Screen {
    let source = Url::parse(&client.client_id)
        .ok()
        .filter(|_| clients::is_document_url(&client.client_id))
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
    let verdict = match (config.known(&client.client_id), source) {
        (Some(_), Some(source)) => Verdict::Verified { source },
        (_, source) => match names::lookalike_of(&client.name, config.protected()) {
            Some(of) => Verdict::Lookalike { of: of.to_string(), source },
            None => Verdict::Unreviewed { source },
        },
    };
    Screen { verdict, destination: clients::destination(redirect_uri) }
}

impl Screen {
    /// Whether to show the app as verified.
    #[must_use]
    pub const fn verified(&self) -> bool {
        matches!(self.verdict, Verdict::Verified { .. })
    }

    /// One or two sentences on who the app is and where approving sends the person, in English.
    #[must_use]
    pub fn about(&self, service_name: &str) -> String {
        let who = match &self.verdict {
            Verdict::Verified { source } => format!("Its details come from {source}."),
            Verdict::Unreviewed { source: Some(h) } | Verdict::Lookalike { source: Some(h), .. } => {
                format!("{service_name} hasn't reviewed this app: its name and details come from {h}.")
            }
            Verdict::Unreviewed { source: None } | Verdict::Lookalike { source: None, .. } => {
                format!("{service_name} hasn't reviewed this app: it named itself when it registered.")
            }
        };
        let where_to = match &self.destination {
            Destination::Site(host) => format!("Approving or cancelling sends you to {host}."),
            Destination::ThisComputer => "Approving or cancelling sends you back to an app on this computer.".into(),
            Destination::App(scheme) => format!("Approving or cancelling opens the app that handles {scheme}: links."),
        };
        format!("{who} {where_to}")
    }

    /// The one warning to show, in English, or none for a verified app.
    #[must_use]
    pub fn warning(&self) -> Option<String> {
        match &self.verdict {
            Verdict::Verified { .. } => None,
            Verdict::Unreviewed { .. } => {
                Some("Approve only if you started connecting this app yourself, just now.".into())
            }
            Verdict::Lookalike { of, .. } => Some(format!(
                "This app is named like {of}, but it isn't {of}. Cancel unless you know exactly which app this is."
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clients::{KnownClient, Registration};
    use chrono::Utc;

    const CODEX: &str = "https://chatgpt.com/oauth/codex/client.json";

    fn config() -> Config {
        Config::new("https://mcp.example.com", "https://app.example.com/oauth/authorize", "https://mcp.example.com/mcp")
            .with_known_clients([
                KnownClient::new(CODEX, "Codex", &["http://127.0.0.1/callback"], false),
                KnownClient::new("https://claude.ai/oauth/claude-code-client-metadata", "Claude Code", &[], false),
            ])
            .with_service_name("Example")
    }

    fn client(id: &str, name: &str) -> Client {
        Client {
            client_id: id.into(),
            registration: if clients::is_document_url(id) {
                Registration::MetadataDocument
            } else {
                Registration::Dynamic
            },
            name: name.into(),
            client_uri: None,
            redirect_uris: vec![],
            secret_hash: None,
            metadata_fetched_at: None,
            created_at: Utc::now(),
            last_connected_at: None,
        }
    }

    #[test]
    fn a_known_app_on_this_computer_gets_no_warning() {
        let s = screen(&config(), &client(CODEX, "Codex"), "http://127.0.0.1:61234/callback");
        assert!(s.verified());
        assert_eq!(
            s.about("Example"),
            "Its details come from chatgpt.com. Approving or cancelling sends you back to an app on this computer."
        );
        assert_eq!(s.warning(), None);
    }

    #[test]
    fn an_unreviewed_app_gets_one_warning() {
        let s = screen(
            &config(),
            &client("https://agent.example.dev/client.json", "Research agent"),
            "http://localhost:9/cb",
        );
        assert_eq!(s.verdict, Verdict::Unreviewed { source: Some("agent.example.dev".into()) });
        assert_eq!(
            s.about("Example"),
            "Example hasn't reviewed this app: its name and details come from agent.example.dev. Approving or \
             cancelling sends you back to an app on this computer."
        );
        assert_eq!(s.warning().as_deref(), Some("Approve only if you started connecting this app yourself, just now."));
        let registered = screen(&config(), &client("abcdefghijklmnopqrstuvwx", "Cursor"), "cursor://anysphere/cb");
        assert_eq!(
            registered.about("Example"),
            "Example hasn't reviewed this app: it named itself when it registered. Approving or cancelling opens the \
             app that handles cursor: links."
        );
    }

    #[test]
    fn a_lookalike_gets_the_stronger_warning() {
        for (id, name, of) in [
            ("https://chatgpt-codex.example.dev/client.json", "Codex", "Codex"),
            ("abcdefghijklmnopqrstuvwx", "\u{421}odex helper", "Codex"),
            ("https://evil.example.dev/c.json", "Claude Code", "Claude Code"),
            ("abcdefghijklmnopqrstuvwx", "Example Official", "Example"),
        ] {
            let s = screen(&config(), &client(id, name), "https://evil.example.dev/cb");
            assert!(matches!(&s.verdict, Verdict::Lookalike { of: o, .. } if o == of), "{name}: {:?}", s.verdict);
            assert_eq!(
                s.warning().unwrap(),
                format!(
                    "This app is named like {of}, but it isn't {of}. Cancel unless you know exactly which app this is."
                )
            );
        }
    }
}
