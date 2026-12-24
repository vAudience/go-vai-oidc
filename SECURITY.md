# Security Policy

`go-vai-oidc` is a generic OpenID Connect Relying Party library for Go. Because it
sits on the authentication path of its consumers, we take security reports seriously.

## Supported Versions

This library is pre-1.0 (`0.x`). Under semantic versioning a `0.x` minor bump
carries **no backward-compatibility guarantee**, so pin an exact tag
(`go get github.com/vAudience/go-vai-oidc@v0.16.0`) and upgrade deliberately.

| Version   | Security fixes |
| --------- | -------------- |
| v0.16.x   | Yes (latest minor) |
| < v0.16.0 | No             |

Security fixes land only on the latest minor. Pin a recent tag and upgrade promptly.

## Reporting a Vulnerability

Please report suspected vulnerabilities **privately** — do **not** open a public
GitHub issue, pull request, or discussion for a security-sensitive defect.

Email **security@vaudience.ai** with:

- A clear description of the issue and its security impact.
- Reproduction steps (or a minimal proof of concept).
- The affected version(s) / commit(s).

We aim to acknowledge new reports within **3 business days** and will coordinate a
fix and disclosure timeline with you from there.

## Scope

This library performs:

- OIDC provider discovery.
- The PKCE authorization-code flow.
- ID-token verification (via `github.com/coreos/go-oidc`).
- Encrypted session cookies (AES-256-GCM).

The following are the **consumer's** responsibility and out of scope for this library:

- Generation, storage, and rotation of the session-encryption secret.
- Correct configuration of the issuer URL, callback/redirect URIs, and client credentials.
- Transport security (TLS) and secure cookie attributes at the deployment boundary.

### `Config.RequireEmailDomain` requires a verified address (since v0.43.0)

A domain match on its own is not a trust boundary. On a realm brokering a
multi-tenant IdP (Microsoft Entra for any tenant), a tenant administrator can set
any address (the "nOAuth" class).

Since v0.43.0, setting `RequireEmailDomain` therefore implies
`RequireEmailVerified`: a login whose ID token does not carry
`email_verified: true` is refused before the domain is compared. The only way
back to a domain-only match is the named opt-out
`Config.AllowUnverifiedEmailDomain: true`. New() logs a WARN on every boot while
it is set, and refuses it without a domain gate or together with
`RequireEmailVerified: true`.

Since v0.43.0 the domain gate also reads the claim with the same strict parse as
the staff predicate. The claim must be exactly one bare RFC 5322 addr-spec, and
its domain must match exactly, ignoring case.
- Refused as malformed: a second `@`, a display-name form, a quoted local part, a
  comment, surrounding whitespace and a trailing dot.
- Refused as a mismatch: a look-alike domain and a sub-domain.

Gate staff surfaces with `Auth.RequireStaff(vaioidc.VAIStaffPolicy())`. It
requires `email_verified`, that strict domain match and a realm role together, and
it ignores the opt-out.

Since v0.43.0 domains are compared with ASCII-only case folding, in the domain
gate and in `StaffPolicy`. Unicode case folding would map U+0130, U+017F and U+212A
onto ASCII letters. A non-ASCII domain matches only a configured domain that is
itself non-ASCII.

Since v0.43.0 sessions are re-checked against the configured gates when read, and
`IssueSession` runs the same gates. A `UserResolver` answer that fails them refuses
the login.

Deployment notes:
- `LogoutRedirect` must be reachable without a session. A refused login lands
  there, and a gated landing page loops through the identity provider.
- A `UserResolver` that builds a new `User` must copy `EmailVerified`.
- An issuer that does not emit `email_verified` (such as a direct multi-tenant
  Entra issuer) refuses every login under a domain gate. Sign in through a
  broker that verifies addresses and maps the claim.
- The strict parse refuses local parts with consecutive, leading or trailing dots
  (`a..b@`).

Between v0.24.0 and v0.42.x the verified gate was opt-in. New() only warned when
the domain gate was configured without it.
