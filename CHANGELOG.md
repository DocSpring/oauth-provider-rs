# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the crates follow [semantic versioning](https://semver.org/). All crates in this repository share one version.

## [Unreleased]

## [0.1.2]

### Added

- oauth-provider: `Config::with_resource_scopes(resource, scopes)` sets the scopes one resource's protected resource
  metadata advertises. A server with a public endpoint and a staff-only one no longer lists the staff scope on the
  public endpoint's metadata, which made clients such as Claude Code ask everyone for it. Resources without their own
  list still advertise every scope.

## [0.1.1]

### Changed

- oauth-provider-axum: the consent and error pages send `Referrer-Policy: same-origin` instead of `no-referrer`. With
  `no-referrer`, browsers post the consent form with `Origin: null`, so an app couldn't check the form came from its
  own page. The redirect that carries the code keeps `no-referrer`.

## [0.1.0]

The first release, extracted from the OAuth server in Talira (talira.ai), which is itself a port of DocSpring's MCP
OAuth server.

### Added

- `oauth-provider`: `Config::validate` (run by `Provider::new`), and `Config::allow_http` for development servers.
- `oauth-provider`: the authorization code flow with PKCE S256; client ID metadata documents and dynamic client
  registration; `iss` in authorization responses; resource-bound tokens; authorization server and protected
  resource metadata; rotating refresh tokens with family revocation on reuse; revocation and introspection; consent
  verdicts with lookalike detection; the `Storage` trait and an in-memory store.
- `oauth-provider-axum`: the JSON endpoints, the consent flow through `AuthorizeApp`, and `require_bearer`.
- `oauth-provider-postgres` and `oauth-provider-sqlite`: `Storage` implementations.
- `oauth-provider-storage-tests`: the storage conformance suite.
- `oauth-provider-mcp`: known MCP clients, `HttpDocuments` and `mcp_config`.
- `oauth-provider-verify`: `Introspector`.
