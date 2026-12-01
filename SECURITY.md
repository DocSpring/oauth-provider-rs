# Security policy

oauth-provider sits on an authorization boundary, so we treat security reports as our first priority.

## Reporting a vulnerability

Please don't open a public issue. Report it privately through GitHub's
[private vulnerability reporting](https://github.com/DocSpring/oauth-provider-rs/security/advisories/new).

Include what you found, how to reproduce it, and which versions it affects. We'll reply as soon as we can and keep
you updated until it's fixed. Once a fix is released, we publish a GitHub security
advisory and a RustSec advisory, and credit you unless you'd rather we didn't.

## Supported versions

The latest minor version gets security fixes. Before 1.0, that's the latest 0.x release.

## Scope

In scope: the crates in this repository, including how they store secrets, check requests and fetch client metadata
documents.

Out of scope: your app's sign-in, consent page markup, rate limiting and deployment, which the crates leave to you.
The README and the crate docs say where.
