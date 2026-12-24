# The app-switcher contract, v1

**Status:** v1, defined 2026-12-24 (go-vai-oidc#10, Task 4). Nothing serves it yet.

**Go types:** `shell.go`:
- `ShellContext`, `ShellIdentity`, `ShellOrg`, `ShellApp`;
- the `ShellApp*` and `ShellReason*` constants and `ShellContractVersion`;
- `NewShellContext`.

The types are additive: the library neither serves nor reads the document.

A suite of products that share one sign-in wants one persistent app switcher in every product. This document fixes
what every product must agree on before anyone builds that switcher: **the data**. That means:
- who is signed in;
- which org they act in, and which orgs they belong to;
- which apps they can open.

It also fixes where each part comes from, how long it may be cached, and how the contract changes over time.

**What this contract does not cover:**
- the look of the switcher;
- which apps a deployment lists;
- how unavailable apps are shown.

Those are product decisions for whoever deploys the products. The contract can carry each of their options without
a version change.

## 1. Why one document, served by each product

- **Every product that uses go-vai-oidc already holds the identity and org data.** It sits in the session's `User`:
  the ID token's claims plus the `UserResolver`'s memberships. Without a shared type, each product exposes it in its
  own shape, with different field names for the same thing. `NewShellContext` derives these two halves once, the
  same way everywhere.
- **A session is per product and host-only.** go-vai-oidc never sets a cookie `Domain`, writes no CORS headers and
  has no profile route. `SessionStatus` is deliberately thin: no profile, so a polled endpoint is not an identity
  oracle. So a product cannot read another product's session from the browser. In v1, **each product serves the
  document from its own session, on its own origin.**
- **The list of apps is a deployment fact.** The deployment tooling derives the products and their public URLs.
  Composing them inside a product, from a request or a host header, is how links go dead silently.
- **Whether an app is available is an entitlement fact**, and it belongs to the identity backend (obol): the plan of
  the active org, plus the person's role in that org.

## 2. The document

```json
{
  "version": 1,
  "identity": { "sub": "…", "name": "Ada Lovelace", "email": "ada@example.com", "email_verified": true,
                "avatar_url": "https://img.example.com/ada.png" },
  "active_org": { "id": "org_…", "name": "Beta GmbH", "slug": "beta", "role": "owner", "active": true },
  "orgs": [ { "id": "org_…", "name": "Alpha AG", "slug": "alpha", "role": "member", "active": false },
            { "id": "org_…", "name": "Beta GmbH", "slug": "beta", "role": "owner", "active": true } ],
  "apps": [ { "key": "chat", "name": "Chat", "url": "https://chat.example.com", "group": "work",
              "state": "available" },
            { "key": "admin", "name": "Administration", "url": "https://app.example.com/admin", "group": "admin",
              "state": "unavailable", "reason": "role" } ],
  "current_app": "chat"
}
```

### `ShellContext`

| Field | Type | Required | Meaning |
|---|---|---|---|
| `version` | integer | yes | The contract version the producer speaks (`ShellContractVersion`, 1). |
| `identity` | object | yes | The signed-in person (below). |
| `active_org` | object or `null` | yes (may be `null`) | The org this session acts in. `null` when the session has none, for example in a product that resolves no org, or at a login before onboarding. |
| `orgs` | array | yes (may be empty) | Every org the session knows the person belongs to, **once each**, and the active org **always included**. An active org the memberships do not name is appended, known by its id only. The array is empty only when the session knows no org at all. |
| `apps` | array | yes (may be empty) | The switcher's rows, **in display order**, as the producer decided them. |
| `current_app` | string | yes (may be `""`) | The `key` of the app serving the document, so the client can mark "you are here". It is `""` unless it names an entry in `apps` (`NewShellContext` enforces this). |

### `identity`: who is signed in

Every field comes from the verified ID token, through `User`.

| Field | Type | Required | Source |
|---|---|---|---|
| `sub` | string | yes | `User.Sub`, the OIDC subject. A client compares it with `SessionStatus.sub` and reloads when it changes, because another person signed in in another tab. |
| `name` | string | yes (may be `""`) | `User.Name`. When it is empty, the client shows `email`. |
| `email` | string | yes (may be `""`) | `User.Email`. |
| `email_verified` | boolean | yes | `User.EmailVerified` (false when absent). **Display only**: no client decision may rest on it. Servers gate with `Config.RequireEmailVerified` or a `StaffPolicy`. |
| `avatar_url` | string | optional | The standard `picture` claim. It is present only when the product lists `picture` in `Config.ExtraClaims`; otherwise the client draws a monogram. |

### `active_org` and `orgs[]`: organizations

They come from `User.OrgID` and `User.Memberships`, which the `UserResolver` fills (obolresolver: from
`/identity/ensure`). They are refreshed at login and whenever the product rewrites the session (`UpdateSession`, for
example after an org switch).

| Field | Type | Required | Source and rule |
|---|---|---|---|
| `id` | string | yes | `Membership.OrgID`, or `User.OrgID` for an active org the memberships do not name. |
| `name` | string | yes (may be `""`) | `Membership.OrgName`. **It is never the id.** When no name is known it is `""`, and the client shows `slug`, then `id` (`ShellOrg.OrgLabel`). |
| `slug` | string | optional | `Membership.OrgSlug`. |
| `role` | string | optional | `Membership.Role` (owner, admin, member, …). It is display only, like `email_verified`. |
| `active` | boolean | yes | True for the org this session acts in. Exactly one entry has it, or none: a membership listed twice appears once (the first entry wins). |

These are not carried, on purpose:
- **teams:** they are per org, and a switcher never needs them;
- **`security_officer`:** it grants something, and a display document is no place for it;
- **realm roles and staff status:** a staff door is decided on the server by `StaffPolicy`, never advertised to a
  client;
- **tokens.**

### `apps[]`: the switcher's rows

| Field | Type | Required | Source and rule |
|---|---|---|---|
| `key` | string | yes | The product's stable handle: the leftmost label of its public origin (`chat` for `chat.example.com`), derived by the deployment. |
| `name` | string | yes | The display name, in the deployment's language. |
| `url` | string | yes | The absolute URL that opens the app: its own origin, or its path on a shared app origin. **It is a deployment fact** handed to the product, never composed from a request or a host header. |
| `group` | string | optional | A grouping label chosen by the deployment. |
| `state` | string | yes | `available`: the person can open it with the active org. `unavailable`: it is listed but cannot be used now. |
| `reason` | string | optional | Only when `state` is `unavailable`. `not_entitled`: the active org's plan does not include it. `role`: the person's role in the active org does not reach it. `no_org`: it needs an active org and the session has none. |

`state` and `reason` are **signposts, not permissions.** Every product authenticates and authorizes every request
itself. A wrong `available` costs one refusal page, never access.

## 3. Rules for producers and consumers

**Who serves it.** Each product serves the document from its own backend:
- on its own origin, behind `RequireSession`;
- built with `NewShellContext(user, apps, currentKey)`, so the identity and org halves are the same in every product.

The path is the product's choice, because API layouts differ. `GET <product prefix>/api/v1/shell` is recommended.

**Same origin only: no CORS, no JSONP.** The document carries the person's name, email and every org they belong to.
So the route:
- sends no `Access-Control-Allow-*` header, so no other origin's script can read it;
- is never offered as JSONP or under any callback parameter;
- answers with `Content-Type: application/json` and `X-Content-Type-Options: nosniff`, so it cannot be loaded as a
  script either.

A product that wants another product's rows calls that product's backend server to server. It never reads them
through the browser.

**Where `apps` comes from.** From two inputs, neither of them in the product's code:
1. **The catalogue** (key, name, url, group, order) comes from the product's deployment configuration.
2. **The decision per row** (`state`, `reason`) comes from the product's existing entitlement reader and the
   session's role in the active org.

If a product already caches entitlements, the decision uses that cache and its TTL. When the entitlement answer is
unknown, the producer applies the same policy that product already uses for entitlement checks, and says which one it
is in its own documentation.

**Caching.**
- **The document carries identity.** Serve it with `Cache-Control: no-store`, and never from a shared cache.
- **A client holds it briefly:** at most 60 s, refetched after an org switch and whenever `SessionStatus.sub`
  changes. It is never persisted (no `localStorage`).
- **The catalogue is fixed per deployment.** It changes only with a deploy.

**What the client must tolerate.**
- Unknown fields are ignored.
- An unknown `state` is treated as `unavailable`.
- An unknown `reason` means "unavailable, reason not known".
- An unknown `group` is shown ungrouped.
- A document missing a required field is malformed: the client renders no switcher at all, never a partial one built
  on guesses.

**What the client must do with the values.**
- **Render every name as text, never as markup.** This covers `identity.name`, org names and slugs, and app names
  and groups. They come from people and from configuration.
- **Follow `url` and `avatar_url` only if they are absolute `https` URLs.** Anything else is not linked, and the
  monogram is drawn instead of the avatar.
- **Never identify or merge accounts by `email`.** The person is `sub`. An address can change hands and may be
  unverified.
- **Drop the document on sign-out**, and whenever `SessionStatus` reports no session.

**Never in the document:** secrets, tokens, internal hosts, or apps the deployment does not publish.

## 4. Versioning

- `version` is an integer. **v1 grows only by addition.** None of these moves the number:
  - a new optional field;
  - a new `reason` or `group`;
  - a new `state` value that older clients may safely read as `unavailable`.
- **A breaking change moves it to `2`.** That is removing or renaming a field, changing a type, or changing a rule a
  client relies on, for example making a required field optional or letting `name` carry an id.
  - A v2 producer serves v1 alongside v2 until every client reads v2, choosing by query parameter (`?v=2`; without
    it, v1).
  - A client sends the highest version it reads and accepts any version up to it.
- **The Go types follow the module's semver.** An additive field is a minor release of go-vai-oidc. A v2 document gets
  new types next to the v1 types, never an edit of them.
- **This file is the contract.** `TestShellContractDocNamesEveryField` fails when a Go field or value is not named
  here.

## 5. Left to the deployment

These do not change the document; each is a decision for whoever deploys the products:
- which apps appear, and in which order;
- whether an unavailable app is hidden (omit the row), shown with its reason, or links to an upgrade page;
- whether a URL is a product's own origin or its path on a shared app origin;
- whether the switcher offers an org switch;
- whether a shared UI component draws it.
