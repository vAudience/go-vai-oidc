# Changelog

## v0.44.1 — 2026-12-31

**Fixed: a page opened with a trailing slash (`/app/`) was refused in a covered session.** The rule that judges an
unusual path as a write also took the slash at the end for unusual. A page load cannot name an organisation, so every
load of such an address answered 409 `ORG_CHANGED`. A GET or HEAD whose path differs from its canonical form by one
trailing slash only is now judged by the path without it: a page is a read, and a route in `ActingGETs` is still a
write. Every other unusual form (`//`, `/../`, an escaped slash) is judged as a write, as before. Only applications
with `SessionOrg.Enabled` are affected; nothing to change when adopting.

## v0.44.0 — 2026-12-31

**One sign-in, one organisation (`Config.SessionOrg`).** Opt-in, off by default. With the option off, nothing changes.

- **The organisation of a session is the identity backend's answer for the sign-in.** It applies to a person
  in several organisations who chose one on the backend's page after signing in.
  - With `SessionOrg.Enabled`, the library tells the `UserResolver` so (`SessionOrgRequested(ctx)`).
  - The resolver forwards the sign-in id (`User.SessionID`, the verified ID token's `sid`) and sets the new
    `User.SessionOrg` from the answer.
  - `User.SessionOrg == nil` means the person is not covered. That session runs today's path, with no header check.
  - A chosen organisation is the session's `OrgID`, at login and at every re-check. An organisation picked
    earlier does not survive a re-check, and `UpdateSession` cannot move it (a WARN is logged).
  - When nothing is chosen, **no organisation is seated, never the first membership**:
    - At login, the browser follows the backend's choice page.
    - Afterwards, every request answers 409 `ORG_CHOICE_REQUIRED` with `choose_url`. The session stands, so
      there is no sign-in loop.
  - A chosen organisation that is not one of the memberships, or nothing chosen with no choice page to go to,
    is a refusal.
- **The copy has an age.**
  - A read is served from a copy at most `ReadMaxAge` old (30 s).
  - A write needs a copy at most `WriteMaxAge` old (2 s). A write is every method except GET, HEAD and OPTIONS,
    plus the `ActingGETs` that the application must state (an empty list must be said).
  - The browser must name its page's organisation in `X-Vai-Org`. A missing or different value answers
    409 `ORG_CHANGED` with the active organisation, and the handler never runs.
  - Concurrent requests of one sign-in share one backend call. A finished answer is reused only within the
    age the request needs.
- **When the backend does not answer:**
  - Reads go on with the copy.
  - Writes go on with a copy at most `StaleWriteMaxAge` old (60 s), then answer 503 `ORG_UNCONFIRMED` with
    `Retry-After`.
  - A session with no organisation seated is not served.
  - Nobody is signed out.
- **Route patterns** for `ActingGETs` and the new `ExemptPaths`:
  - an exact path;
  - a prefix with `/*`;
  - `{name}` segments, each standing for one non-empty segment.
- **WebSocket upgrades:** a browser cannot set a header on one. On an upgrade only, the organisation may stand in
  the query parameter `SessionOrg.QueryParam` (default `vai_org`). A header and a query that differ are refused.
- **Exempt routes are never judged:**
  - the library's own routes (sign-in, callback, **sign-out**, session, session sync) under the mount that
    `LoginPath` names, so sign-out works for a session that still has to choose;
  - `ExemptPaths`.
- **OptionalSession serves a read without the session when no organisation can be given.** That is a session
  that must still choose, or the backend is down with nothing seated. It answers as for no session at all, never
  org-less and never as a JSON refusal. Pages, assets and forms opened from a mail run under it. A write is
  still judged.
- **`SessionOrgPendingFromContext(ctx)`:** when OptionalSession serves a request without the session because
  the session must choose (ORG_CHOICE_REQUIRED, with `ChooseURL`) or nothing is seated and the backend did not
  answer (ORG_UNCONFIRMED), the application can tell that from "no session". The person is signed in, so a
  client that sends "no session" to sign-in must answer with its own one page or refusal instead, or it loops
  through the choice page.
- **`ErrSessionOrgPending`:** `Session(r)` and `AccessToken` on a route WITHOUT the middleware refuse a covered
  session that has no organisation seated, instead of handing out an empty organisation. ⚠️ Before switching
  SessionOrg on, check every route that reads the session without RequireSession/OptionalSession.
- **Freshness of a shared answer:** a request that joins an answer already being fetched asks again when that
  answer was asked more than its own allowed age before the request arrived, so a write is never judged on a
  copy older than `WriteMaxAge`. Answers (here and on revalidation) are stamped when they were asked.
- **Smaller:**
  - a waiter whose own request was cancelled never lets a write through;
  - a consumer's `UpdateSession` cannot drop the sign-in's session id;
  - WebSocket detection reads every `Connection` line;
  - `{$}` and `{name...}` (net/http spellings with another meaning) are refused in the patterns.
- **Known limits, stated:**
  - Sessions issued before the switch is turned on are judged only after a new sign-in or a revalidation that
    re-asks the backend.
  - The patterns are matched against the request path. A router that rewrites its routing path in other ways
    (for example by stripping an extension) can disagree with them.
  - With `LoginPath` at the root (`/login`), the library's own `/logout`, `/session` and `/session/sync` are
    the exempt own routes; an application must not mount its own routes there.
- **`change_url`:** the backend's page where the organisation is changed. It is admitted like a landing URL,
  carried in the copy (`SessionOrg.ChangeURL`) and returned in `active_org` and in every refusal.
- **The application words the refusal:** `SessionOrg.Refuse(w, r, SessionOrgRefusal)` gets the status, the code,
  the active organisation and the choice page. Without the hook, the body is JSON.
- **The session endpoint carries `active_org`** (id, name, revision), so a page can compare the revision on focus.
- **A session minted by `IssueSession` (a server-side password exchange) is never covered** and forwards no sign-in
  id. Its sign-in is one no browser cookie knows, so the choice page could never record a choice for it.
- `obolresolver` sends `session_id` only when the library enforces the contract and the token carried a `sid`.
  It reads `active_org` as follows:
  - absent: not covered;
  - `null`: covered, nothing chosen;
  - an object: the choice.
  An object without `org_id` is an error. `ClientVersion` is `go-vai-oidc/0.44.0`.

## v0.43.0 — 2026-12-24

**The email-domain gate requires a verified address by default.** ⚠️ Behaviour change for consumers that set
`RequireEmailDomain` without `RequireEmailVerified`.

- A domain match on an unverified address is not an identity check. A tenant administrator of a brokered
  multi-tenant IdP can set any address (the "nOAuth" class). `RequireEmailDomain` therefore now implies
  `RequireEmailVerified`: `applyDefaults()` sets it whenever the domain gate is set.
  - A login whose ID token lacks `email_verified: true` is refused at the callback with reason
    `email_not_verified`, before the domain is compared.
- **Sessions are re-checked against the configured gates when read.** With a domain or verified gate set, every path
  that serves a request from the session cookie applies the stored `email_verified` and the strict domain check:
  `RequireSession`, `OptionalSession`, the session endpoint, revalidation (which runs on the checked session), session
  sync and `UpdateSession` / `AccessToken`. A session that fails is an invalid session: the browser signs in again,
  and the login gates decide. Logout still reads the cookie unchecked, for the ID-token hint.
- **`IssueSession` runs the same gates** and returns `ErrEmailNotVerified`, `ErrEmailClaimMissing` or
  `ErrEmailDomainMismatch` without writing a cookie.
- **A `UserResolver` answer must still pass the gates.** A login whose resolver returns a user that fails them (for
  example, one built without `EmailVerified`) is refused with reason `resolver_answer_fails_identity_gate`. At
  revalidation, such an answer ends the session.
- **Domains are compared with ASCII-only case folding**, in the domain gate and in `StaffPolicy`. A non-ASCII domain
  matches only a configured domain that is itself non-ASCII, byte for byte apart from ASCII case.
- New() logs one INFO line when the domain gate implies the verified gate, and names the opt-out.
- New `Config.AllowUnverifiedEmailDomain` is the only, named opt-out back to the domain-only match. New() logs a
  WARN on every boot while it is set. It refuses (`ErrInvalidConfig`) when:
  - the domain gate is empty;
  - the opt-out is combined with `RequireEmailVerified: true`.
- The v0.24.0 WARN ("domain gate without the verified gate") now fires only for the opt-out, because the plain
  domain gate can no longer be unverified.
- **The domain gate reads the claim with the staff predicate's strict parse** (`net/mail`, a bare addr-spec parsed
  back to exactly the claim, then an exact domain comparison that ignores case).
  - Refused as malformed (`ErrEmailClaimMissing`, reason `email_claim_missing_or_malformed`): a second `@`, a
    display-name form, a quoted local part, a comment, surrounding whitespace, an empty local part, a trailing dot.
  - Refused as a mismatch: a look-alike domain and a sub-domain, as before.
  - The opt-out does not relax the parse.
- `RequireStaff` / `StaffPolicy.Check` are unchanged. They always required `email_verified`, and the opt-out does
  not affect them.
- **Upgrade:**
  - A consumer whose realm does not put `email_verified` into the ID token now refuses every login once it sets
    `RequireEmailDomain`. Map the claim, or set `AllowUnverifiedEmailDomain: true` deliberately.
  - With the domain gate set, an address that is not one bare addr-spec is now refused, also for a consumer that
    already set `RequireEmailVerified`.
  - Existing sessions are re-checked on their next request. A cookie without a stored `email_verified` (minted
    before v0.24.0, under the opt-out, or before a gate was configured) signs in once more. Gate consumers see one
    extra login per affected browser.
  - `LogoutRedirect` must be reachable without a session. A refused login is sent there. If that page sits behind
    `RequireSession`, the browser loops between the identity provider (whose own session is still valid) and the
    callback.
  - A `UserResolver` that builds a new `User` must copy `EmailVerified` (and keep `Email`), or every login is
    refused. The bundled `obolresolver` keeps the identity it is given.
  - An issuer that does not put `email_verified` into the ID token (for example, a direct multi-tenant Entra
    issuer) now refuses every login under a domain gate. Sign in through a broker that verifies addresses and maps
    the claim, rather than reaching for the opt-out.
  - The strict parse refuses some addresses that mail servers accept: consecutive dots in the local part (`a..b@`),
    and a leading or trailing dot.
  - A consumer without a domain or verified gate sees no change.
- Tests are in `email_domain_verified_test.go`, which goes end to end with the shipped default: signed ID token →
  callback → `RequireStaff`. Cases:
  - unverified in-domain, and the claim absent: the login is refused;
  - verified in-domain without a role: the login succeeds and the staff gate answers 403;
  - a look-alike domain, a sub-domain, and the domain as a prefix: the login is refused;
  - real staff: admitted;
  - the opt-out: the login succeeds, but the staff gate still refuses an unverified address.

  Also tested: a second `@`, a display-name form and a trailing dot are refused end to end, even with the opt-out
  (second `@`), plus the pure-function strict-parse table in `email_domain_test.go`. It replaces the test that pinned
  an empty local part as admitted. And the config default table and both refusals. The `staff_test.go` cases now name the opt-out where they
  relied on the old default.

## v0.42.0 — 2026-12-24

**The app-switcher contract, v1** (go-vai-oidc#10). Additive: no behaviour, route, cookie or configuration change.

- `docs/app-switcher-contract.md` defines the one document a product serves for a shared app switcher:
  - identity;
  - the active org and the memberships;
  - the app rows, each with an `available`/`unavailable` state and a reason;
  - the current app.

  It also sets:
  - the source of truth for each part: the ID token, the UserResolver's memberships, the deployment's catalogue,
    entitlements;
  - caching: `no-store`, a client holds it at most 60 s and refetches on an org switch or a `sub` change;
  - same-origin only: no CORS headers, no JSONP;
  - tolerance rules, and what a client does with the values (text only, `https` links only, never matching accounts
    by email, dropping the document on sign-out);
  - versioning: an integer `version`, and v1 grows only by addition.
- New types in `shell.go`: `ShellContext`, `ShellIdentity`, `ShellOrg`, `ShellApp`, the `ShellApp*`/`ShellReason*`
  constants and `ShellContractVersion`.
  - `NewShellContext(user, apps, currentApp)` derives the identity and org halves from a session's `User`. It never
    presents an org id as a name, and copies its inputs.
  - `Orgs` lists each membership once, so at most one org is active, and always includes the active org. An active
    org the memberships do not name is appended by its id.
  - `CurrentApp` is `""` unless it is the key of one of the apps.
  - `ShellOrg.OrgLabel` gives the name, then the slug, then the id.
- Nothing serves or reads the document yet. Each product's backend serves it from its own session (the doc's §3).
- Tests are in `shell_test.go`:
  - a golden wire-shape test with every field filled in;
  - `TestShellContractDocNamesEveryField`. It reads every JSON tag by reflection and requires a table row for it in
    its own type's section of the contract. It also requires every `ShellApp*`/`ShellReason*` value.
- `obolresolver.ClientVersion` is `go-vai-oidc/0.42.0`.

## v0.41.1 — 2026-12-22

**go-jose/v4 4.1.4 → 4.1.9: three security advisories fixed** (go-vai-oidc#42, found by the aigentverse team in
aigentverse#668). Patch: no API change.

- GO-2026-6810: denial of service when parsing JWKs with RSA keys.
- GO-2026-6812: stack exhaustion on deeply nested JSON.
- GO-2026-6813: panics in JSON parsing and CBC-HMAC processing.

go-jose is indirect, through `coreos/go-oidc/v3`. A consumer resolves the highest version anything requires, so taking
this release raises every consumer that has not already required 4.1.5 or later itself.
- **Toolchain `go1.26.12`** (was 1.26.11): with go-jose fixed, `make vuln` was still red on three `net/http` advisories
  reachable through `oidc.NewProvider` (GO-2026-7049, GO-2026-7051, GO-2026-7052), all fixed in 1.26.12, the toolchain
  vaik8s already builds with. The `go` directive (consumer floor) stays 1.26.0.

## v0.41.0 — 2026-12-12

**`Config.FlowCookiePrefix`: a name prefix for every flow cookie, so two brokers on one origin stop sharing them** (go-vai-oidc#40, from aigentverse#125). Additive.

- New `Config.FlowCookiePrefix` (default `""`: every name is byte-for-byte what v0.40.0 wrote; a test asserts it). It is
  prepended to EVERY flow cookie: the per-flow state, the PKCE verifier, the `max_age` marker, the session-sync marker and
  the `kc_action` marker, plus their fixed pre-v0.37.0 fallback names, and it is what `makeRoomForFlow` counts and evicts by.
  Order: `[__Host-]<FlowCookiePrefix>vai_oidc_state_<12 hex>`. The session cookie is unaffected (`CookieName`).
- Validated at `New()` (`ErrInvalidConfig`): an RFC 6265 cookie-name token, at most 32 bytes. A prefix that begins
  `__Host-` (any case) needs `InsecureCookie=false` and `CookiePath="/"`; `__Secure-` needs `InsecureCookie=false`, because
  the browser would otherwise drop every flow cookie silently. With `CookieHostPrefix`, a prefix already starting `__Host-`
  is not doubled. `CookieName` has no such validation today and is left as it was.
- `__Host-` requires Path=/, so a broker on a non-root `CookiePath` (e.g. `/definitions`) cannot use `__Host-` or
  `CookieHostPrefix`; give it a plain `FlowCookiePrefix` instead.
- Fix: `makeRoomForFlow` counted any cookie whose name merely started with `<prefix>vai_oidc_state_`; it now counts only a name
  that continues with exactly a 12-hex flow suffix, so another broker's longer-named cookie is never mistaken for a flow.
- ⚠ Setting or changing it renames the flow cookies; a login in flight across that deploy ends at `LogoutRedirect`.

## v0.40.0 — 2026-11-24

**Go 1.26 consumer floor: `go 1.26.0` + `toolchain go1.26.11`** (go-vai-oidc#33, stack-wide move vaik8s#2284).
No API, cookie or configuration change.

- ⚠ **`go.mod` `go 1.25.0` → `go 1.26.0`.** A consumer still on Go 1.25 cannot build v0.40.0; every stack
  consumer is on 1.26.11. Minor bump because this module is pre-1.0 and the floor is the only change. The
  `toolchain go1.26.11` pin (v0.38.0) is unchanged; `make vuln` analyses it and reports 0 reachable.
- Lint tool pin `GOLANGCI_VERSION` v2.3.0 → v2.13.2 (built with Go 1.26; v2.3.0 predates the 1.26 language
  version). README requirements say Go 1.26+.
- Tooling only: `scripts/ci-gitleaks.sh` updated to the canonical v10 (verbatim from vaik8s): it unsets `GITLEAKS_CONFIG*`, refuses any spelling of `disabledRules` in `.gitleaks.toml`, and runs a canary-by-use check of the effective config before the real scan.

Tooling only: `make ci-local` gains `tidy-check` (`go mod tidy -diff`) and a full-history `gitleaks` scan (`scripts/ci-gitleaks.sh`, 8.30.1 pinned by sha256), replacing the retired GitHub Actions `security.yml`. It is THE gate before every merge and release tag.

## v0.39.0 — 2026-11-14

**An authenticator app as an optional second factor: `kc_action=CONFIGURE_TOTP` and `Auth.KCActionURL`.** Additive.

- `/auth/login?kc_action=CONFIGURE_TOTP` is now accepted beside `UPDATE_PASSWORD` (`KCActionConfigureTOTP`), matched
  exactly; every other value is still **refused with 400** (`webauthn-register`, lower case, padded, …). Keycloak shows
  its own QR-code form; the outcome comes back as `kc_action_status=success|cancelled|error`, through the same per-flow
  marker cookie and the same code-less callback handling as the password (v0.38.0) — nothing there is action-specific.
- `Auth.KCActionURL(action, returnTo)` builds the login URL for either action (`ErrInvalidKCAction` for any other,
  `ErrInvalidReturnPath` as before); `PasswordActionURL` is now `KCActionURL(KCActionUpdatePassword, …)`.
- ⚠ Whether the realm offers the action is Keycloak's: a realm with the OTP required action disabled answers
  `kc_action_status=error`, which the caller reports as such.
- ⚠ The landing URL carries the status only, not the action (review LOW-1): a caller offering both tells them apart
  itself (a per-click marker, or a `returnTo` per action).

## v0.38.0 — 2026-11-13

**Set or change the Keycloak password from the app: `kc_action=UPDATE_PASSWORD` and `Auth.PasswordActionURL`.**
Additive. A person who signed in through a Google or Microsoft broker and has no password yet sets their first one
through the same form.

- **`/auth/login?kc_action=UPDATE_PASSWORD`** forwards `kc_action` to the authorization request (Keycloak
  application-initiated actions). The value is allowlisted: `KCActionUpdatePassword` only, matched exactly. Any other
  non-empty value is **refused with 400**, like a malformed `max_age` (v0.28.0) — dropping it would silently turn a
  password change into an ordinary login. It is NOT in `authCodeExtras`' generic list.
- The flow is marked by a per-flow `vai_oidc_kc_action` cookie (`flowcookies.go`: same suffix, `Max-Age`, duplicate
  refusal and clearing as the other flow cookies; it counts toward no new cap).
- **The callback appends `kc_action_status=success|cancelled|error`** to the post-login target (`postLoginTarget`, so
  the stored redirect is re-validated) for a kc_action flow only. An unrecognised value is never echoed; a flow that
  did not ask for an action ignores the parameter.
- **A code-less kc_action callback is not a failed login.** What Keycloak sends back, read from its source
  (keycloak/keycloak `main`, cross-checked on tags 21.1.2 … 26.0.0):
  - `LoginActionsService.requiredActionPOST` handles the form's `cancel-aia` by setting
    `KcActionStatus.CANCELLED` and calling `AuthenticationManager.nextActionAfterAuthentication`; success sets
    `SUCCESS`, and the not-configured / disabled / not-initiable cases in `AuthenticationManager.executeAction` and
    `getApplicableRequiredActionsSorted` set `ERROR` and also continue. `OIDCLoginProtocol.authenticated` then adds
    `kc_action_status` (and `kc_action`) **next to a normal `code`** — so on Keycloak 21+ every one of those is an
    ordinary login plus a status, and the session is re-minted as usual.
  - A required action whose context ends in `FAILURE` goes through `interruptionResponse` →
    `OIDCLoginProtocol.sendError(Error.CONSENT_DENIED)`: `error=access_denied`, **no code and no
    `kc_action_status`** (`buildErrorRedirectUri` adds neither).
  - Keycloak 22.0.5's `sendError` still carries `CANCELLED_AIA` (`error=access_denied`, "User cancelled
    aplication-initiated action.") and `CANCELLED_AIA_SILENT` (no `error` at all); on `main` those errors have no
    caller in `services`, but an older or customised server can still send them without a code.
  - So for a kc_action flow a callback without a code — after the state check, which still refuses a mismatch to
    `LogoutRedirect` — redirects to the stored target with Keycloak's own status if recognised, else `cancelled` for
    `access_denied` or no error, else `error`. It mints nothing, never calls the token endpoint and leaves the
    existing session cookie untouched. A non-kc_action flow without a code is refused exactly as before.
- **`func (a *Auth) PasswordActionURL(returnTo string) (string, error)`** builds
  `<LoginPath>?kc_action=UPDATE_PASSWORD&redirect=<returnTo>`, validating `returnTo` like `StepUpLoginURL`
  (`ErrInvalidReturnPath`).
- **Guards** (`passwordaction_test.go`; each revert-checked red): `TestLogin_KCAction` (refused values, forwarding,
  marker), `TestCallback_KCActionStatus` (appended only for kc_action flows, unknown/miscased status not echoed),
  `TestCallback_KCActionWithoutCode` (no exchange, no session cookie written, status mapping),
  `TestCallback_KCActionWithoutCode_StateMismatchRefused`, `TestCallback_KCActionDuplicateMarkerRefused`,
  `TestPasswordActionURL`.
- **Toolchain `go1.26.11`** (was 1.26.10): `make vuln` was red on `main` for GO-2026-6859 (`net/http`, fixed in
  1.26.11). The `go` directive (consumer floor) stays 1.25.0.
- `obolresolver.ClientVersion` → `go-vai-oidc/0.38.0`.

## v0.37.1 — 2026-11-07

**Security: `isValidRedirect` refused only the shapes that are dangerous BEFORE URL normalisation** (go-vai-oidc#30).
`/auth/login?redirect=%2F%09%2Fevil.example.com` passed (`/\t/evil.example.com`), the tab survived into the post-login
`Location` header, and browsers (WHATWG URL parsing strips ASCII tab, LF and CR) resolved it to `//evil.example.com`:
an open redirect after login for every consumer. **Bump every consumer.**

- `isValidRedirect` now accepts only a same-origin path: first byte `/`, second byte neither `/` nor `\`; no
  backslash, no `://`, no control character (0x00-0x1F, 0x7F, C1) and no whitespace (incl. NBSP, U+2028) anywhere,
  no invalid UTF-8; and `net/url` must parse it to no scheme, host, userinfo or opaque part with an escaped path
  starting `/` and not `//`.
- Percent-encoding is deliberately not decoded: `/auth/login` already decodes one layer through `Query().Get`
  (so `%2F%09%2Fhost` arrives as `/\t/host` and is refused), and the value reaches `Location` verbatim, so a literal
  `/%09/host` or `/%2F%2Fhost` is a path segment, not a tab or slash.
- The callback re-validates the redirect read back from the state cookie (`postLoginTarget`); a stored value that
  fails falls back to `PostLoginRedirect`. Covered call sites: `/auth/login`, `RequireSession` (both arms),
  `unauthenticated`, `StepUpLoginURL`, `consumerReturnTo`, `landingConsumerReturnTo`, `postLoginTarget`.
- **Guards:** `TestIsValidRedirect_SameOriginPathOnly`, `TestIsValidRedirect_DecodedQueryPayload`,
  `TestPostLoginTarget_RevalidatesStoredRedirect`, `TestStepUpLoginURL_RefusesControlCharacters` (17 cases red on
  v0.37.0).

## v0.37.0 — 2026-11-07

**Per-flow state/PKCE cookies: two logins in flight in one browser both complete** (atlas#1084).

- Before, the state, PKCE verifier, step-up `max_age` marker and sync marker each had ONE fixed name per
  instance. Two tabs starting a login overwrote each other's cookies, and the first callback then cleared
  the survivor, so BOTH failed and landed on `LogoutRedirect`. atlas#1084 (a signed-out visit redirects
  straight to `/auth/login`) makes that ordinary: a browser restoring two expired tabs starts two flows.
- Each flow's cookies are now named `<name>_<suffix>`, the suffix being 12 hex characters of SHA-256 of the
  flow's own `state` (never the state itself). The callback derives the suffix from its `state` query
  parameter, reads that flow's cookies, and clears ONLY them. The full state is still compared in constant
  time against the cookie's value; duplicate (tossed) refusal and `CookieHostPrefix` apply per name as before.
- **Rolling upgrade:** when no per-flow cookie matches, the callback falls back to the fixed pre-v0.37.0 names,
  so a login started on an old instance still completes.
- **Bounded:** at most `maxConcurrentFlows` (4) flows. At the cap a new start evicts only the OLDEST — just
  enough to make room — ordered by a start time the per-flow state value now leads with
  (`<base36 ms>~<state>[|<redirect>]`; `parseStateCookie` reads both shapes). The stored redirect is capped at
  `maxFlowRedirectBytes` (1 KiB) and dropped when longer, so four pending flows stay well under an ingress's
  8 KiB header buffer (the login then lands on `PostLoginRedirect`). `Max-Age` stays 300 s.
- **Behaviour change:** an ordinary login no longer writes a `vai_oidc_max_age` clear — a per-flow marker
  cannot be inherited by a later flow. The default login's Set-Cookie header changes NAMES only (attributes
  unchanged); `TestLogin_DefaultSetCookieHeaderIsUnchanged` now pins the suffixed shape.
- **Guards:** `TestLogin_TwoFlowsInterleavedBothSignIn` (a cookie jar, two starts, two callbacks, a token
  endpoint that checks each code's PKCE verifier; proven red with a constant suffix),
  `TestCallback_UnknownStateClearsNoOtherFlow`, `TestLogin_ConcurrentFlowsEvictOldestFirst` (proven red by
  clearing every flow at the cap), `TestLogin_LongRedirectIsNotStored` (proven red without the bound),
  `TestParseStateCookie_LegacyAndPerFlowValues`.
- `obolresolver.ClientVersion` → `go-vai-oidc/0.37.0`.

## v0.36.0 — 2026-10-27

**obol#497 — invitations auto-accept only for a verified address.** `obolresolver` now forwards the session's
`email_verified` to obol's `/api/v1/identity/ensure`. Additive on the wire.

- `obolresolver.IdentityEnsureRequest` gains `EmailVerified bool` (`json:"email_verified"`), set from
  `vaioidc.User.EmailVerified` — the ID token's `email_verified` claim (carried since v0.24.0). It is exactly
  the claim, **never defaulted to true**; a session minted before v0.24.0 decodes false.
- obol 3.498.0 (ADR-502) auto-accepts pending org invitations at ensure ONLY on an explicit
  `"email_verified": true` — an invitation is a grant keyed on the ADDRESS, so an unverified (or nOAuth-style
  claimed) address must not take it. obol reads absent and false alike (fail closed); this module sends the key
  explicitly, so an unverified session arrives as `false`, distinguishable from a pre-v0.36.0 caller.
- **Without this version, obol ≥ 3.498.0 auto-accepts no invitation at sign-in**: an invited person accepts on
  obol's invite page instead (one click). An older obol ignores the field, so the bump is safe ahead of obol.
- **Guard:** `TestEnsureBodyCarriesEmailVerified` reads the RAW ensure body for a verified, an unverified and a
  zero-value user (proven by forcing the field to `true`: the unverified arms go red).
- `obolresolver.ClientVersion` → `go-vai-oidc/0.36.0`.

## v0.35.0 — 2026-10-26

**`Membership.SecurityOfficer`: obol's per-org information-security-officer designation rides the session**
(atlas#984 / obol#485). Additive: a session without a designated membership encodes byte-for-byte as v0.34.0's.

- `vaioidc.Membership` gains `SecurityOfficer bool` (`json:"security_officer,omitempty"`), and
  `obolresolver.IdentityEnsureMembership` the same field, copied by `toVaiMemberships`. obol 3.495.0 (ADR-499)
  emits `security_officer` on every `/api/v1/identity/ensure` membership row; atlas reads it per org from the
  browser session (`membershipFor`).
- **Absent means false — fail CLOSED.** An older obol emits no key and every session minted before v0.35.0
  carries none; both decode to false. ⚠ false is therefore also "not said", never "obol says not the officer".
- **Cookie cost: zero unless designated.** `omitempty` keeps a non-designated membership's encoding unchanged;
  a designated one adds `,"security_officer":true` (24 bytes of JSON, ~32 after AES-GCM + base64) — at most once
  per org, far inside the 3,500-byte chunk size and the 8-chunk cap.
- **Guards:** a session-cookie round trip with two orgs of opposite value; the absent-key decode; the
  zero-cost encoding; and `TestToVaiMemberships_CopiesEveryField`, a reflection inventory that fails when a
  field of obol's membership row has no same-tagged twin on `vaioidc.Membership` or is not copied (proven by
  deleting the copy line).
- `obolresolver.ClientVersion` → `go-vai-oidc/0.35.0`.

## v0.34.0 — 2026-10-23

**`Config.LandingReturnPath`: a landing can return through the consumer's own door.** Additive: nil keeps
every redirect byte-for-byte what v0.33.0 sent.

### The gap

When the identity backend answers a login with a redirecting landing (obol's org chooser for a person in
several organisations), the callback has already seated the session in the organisation the backend listed
first, and `consumer_return_to` named the login's own target. Two failures followed, both measured on
aigentverse (varuul, 2026-10-23):

- **A plain sign-in carried no return at all.** With no deep link the target is `/`, which
  `consumerReturnTo` deliberately drops, so obol's chooser exited to obol's own dashboard and the person
  never came back to the service they signed into.
- **A deep link came back without the pick.** The chooser returned straight to the target, so the session
  still held the pre-choice organisation.

### The option

`LandingReturnPath func(target string) string` is asked for the path to return through, with the login's
target (the deep link, else `PostLoginRedirect`, `/` included). Its answer must be a safe relative path
(`isValidRedirect`); anything else is ignored and the target is carried as before. aigentverse passes
`/auth/reseat?return_to=<target>`, the door that re-asks obol and seats the pick.

### Also

- **Build toolchain `go1.26.9` → `go1.26.10`** (`go.mod` `toolchain`; the `go 1.25.0` consumer floor is
  unchanged): clears GO-2026-6809 (crypto/x509 distrusts compromised intermediates), which `make vuln`
  reported on v0.33.0's tree.

## v0.33.0 — 2026-10-18

**A chunked session write logs at DEBUG; WARN only near the chunk cap.** Additive: no API, cookie or
configuration change.

A session that retains tokens is routinely larger than one cookie — every write of an aigentverse
session on styx is ~5.2 KB in 2 chunks — so the WARN `session exceeds the single-cookie limit` fired on
every session write (376 lines in four hours of one service's log) and said nothing an operator could act
on. Chunking itself works as designed (v0.13.0).

- A chunked write now logs that message at **DEBUG**, with the same `cookie_bytes` / `cookie_chunks`.
- From **`maxSessionCookieChunks / 2` = 4 chunks** (~14 KB) it logs at **WARN**: the session is growing
  towards the 8-chunk cap, where the write is refused.
- The doc comments of `CookieSizeWarnThreshold` and `Config.RetainTokens` say so; the threshold's value is
  unchanged.

## v0.32.0 — 2026-10-10

**Cookie-tossing hardening: `__Host-` cookies, duplicate refusal, same-site callback refusal**
(asked by insula's security review). Additive: with neither new option set, every cookie name and
attribute is byte-for-byte what v0.31.0 wrote.

### The gap

A login host whose parent domain is not on the Public Suffix List shares a site with every sibling
host, and a sibling can set `Domain=<parent>` cookies the login host reads. The flow cookies
(`vai_oidc_state`, `vai_pkce_verifier`) were unprefixed, so a hostile sibling could plant its own
state + verifier and navigate a victim to `/callback?code=<attacker's>&state=<attacker's>`: login
CSRF into the attacker's account (the state cookie also carries the post-login redirect).

### What changed

- **`Config.CookieHostPrefix bool`** (opt-in) — every cookie the package sets gets the `__Host-`
  prefix: state, PKCE verifier, sync marker, step-up `max_age` marker, and the session cookie and
  its chunks (`CookieName` is prefixed unless it already is). `New()` refuses it with
  `InsecureCookie` or a `CookiePath` other than `/` (`ErrInvalidConfig`), because browsers silently
  drop a `__Host-` cookie that is not Secure + Path=/. Enabling it signs existing sessions out once
  (the session cookie is renamed).
- **Duplicate flow cookies are refused (always on).** The login callback, the sync callback and
  the step-up `max_age` check read their cookies through `uniqueCookie`: two cookies of one name is
  a tossed one, refused through the existing paths (redirect to `LogoutRedirect`; sync → `error`;
  `max_age` → login refused). The login callback clears this host's flow cookies on that path. A
  request that only ever carried ONE of each behaves exactly as before.
- **`Config.RejectSameSiteCallback bool`** (opt-in) — the callback refuses a request whose
  `Sec-Fetch-Site` is `same-site` or `same-origin`; an absent header passes. Nothing is cleared, so
  a genuine login in flight survives the attempt. ⛔ Not for an IdP that is same-site with the
  callback.
- `New()` warns (does not refuse) when a hand-written `__Host-` `CookieName` cannot be satisfied
  (`InsecureCookie` or `CookiePath != "/"`), so no upgrade becomes a boot failure.
- No server-side MAC binding state to verifier: the IdP already binds the code to the PKCE
  challenge and the state is compared in constant time; a tossing attacker plants a genuine pair it
  obtained from `/auth/login` itself, which a MAC would accept. See `cookieguard.go`.
- `obolresolver.ClientVersion` = `go-vai-oidc/0.32.0`.
- **Build toolchain `go1.25.13` → `go1.26.9`** (`go.mod` `toolchain`; the `go 1.25.0` consumer
  floor is unchanged). `make vuln` was red on main: nine stdlib advisories (GO-2026-6603..6617 in
  net/http, net/textproto, crypto/tls) have no fix on the 1.25 line (go1.25.14 still reports them).
  ⚠️ `make lint` now needs a golangci-lint built with Go ≥ 1.26
  (`GOTOOLCHAIN=go1.26.9 go install …golangci-lint@…`, or `make lint GOLANGCI_LINT=<path>`).

### Tests (mutation-proven: reading the first duplicate, a no-op prefix, a dropped Secure check and
a no-op Sec-Fetch-Site check each turn their named tests red)

- `TestConfig_CookieHostPrefix_Validation`, `TestConfig_HandPrefixedNameWithoutOptionWarns`.
- `TestLogin_FlowCookieNamesAndAttributes`, `TestLogin_DefaultSetCookieHeaderIsUnchanged` — the
  default `Set-Cookie` lines are pinned verbatim.
- `TestCallback_CookieHostPrefix` — prefixed flow signs in with a prefixed session; planted
  unprefixed cookies never reach the token endpoint.
- `TestCallback_DuplicateFlowCookieIsRefused` — tossed state (sorted first), verifier, both, and
  `max_age` marker, each against a passing control; `TestSyncCallback_DuplicateFlowCookieIsAnError`.
- `TestCallback_RejectSameSiteCallback`, `TestSyncCallback_RejectSameSiteCallback`, `TestUniqueCookie`.

## v0.31.0 — 2026-10-07

**A side-effect-free session read, and an update that writes only on a change** (go-vai-oidc#22,
asked by aigentverse's `GET /auth/reseat`). Purely additive: two new methods, no signature or
behaviour change for existing callers.

### The gap

There was no way to READ the session without a write. `OptionalSession` / `RequireSession` may
revalidate and rotate the refresh token; `UpdateSession` always re-encrypts and writes the cookie. A
consumer that only needed to read had to call `UpdateSession` with a copy-only mutation and a
throwaway `ResponseWriter` — re-encrypting for nothing and, under `RetainTokens`, logging the
chunked-cookie WARN on every read. And a consumer that writes only *sometimes* had no way to skip
the write: every session `Set-Cookie` re-sends the refresh token this request carried, so a needless
write can overwrite a rotation another tab made a moment earlier.

### What changed

- **`Auth.Session(r) (*User, error)`** — the session r is served with: under the middleware, the
  request-scoped payload (revalidation, re-resolution and earlier `UpdateSession` calls included);
  otherwise the decoded cookie, through the SAME decoder the middleware uses, with the session's own
  expiry enforced. The middleware's sentinels (`ErrNoSession`, `ErrSessionInvalid`,
  `ErrSessionExpired`, or the reason `OptionalSession` recorded, e.g. `ErrSessionRevoked`). Never
  revalidates, rotates, re-encrypts or writes. Returns a deep copy.
  ⛔ **Not an authentication gate**: it skips revalidation, so an IdP-ended session reads as valid
  until its own expiry. Gate with the middleware; read with this.
- **`Auth.UpdateSessionIf(w, r, mutate func(*User) bool) (bool, error)`** — `UpdateSession` that
  writes only when `mutate` returns true, and reports whether it wrote. `mutate` gets a deep copy, so
  a declined change persists nothing — neither the cookie nor the request-scoped session a later
  `UpdateSession` builds on.
- `obolresolver.ClientVersion` = `go-vai-oidc/0.31.0`.

### Tests (each mutation-proven: ten mutations, each turned its named test red)

- `TestSession_HasNoSideEffect` — fresh, stale-past-the-revalidation-floor and chunked `RetainTokens`
  sessions: zero IdP calls, no chunked-cookie WARN. Red when Session revalidates or re-encrypts.
- `TestSession_VerdictsMatchTheMiddleware` — valid, chunked, expired, absent, tampered and
  missing-chunk cookies driven through BOTH `OptionalSession` and `Session`: same served/refused
  verdict, same sentinel. Red when the expiry check is dropped.
- `TestSession_ReturnsADeepCopy` — under the middleware (where readers share one payload) editing the
  returned memberships, team ids, claims and realm roles leaves a second read unchanged. Red on a
  shallow copy of each field.
- `TestSession_ReadsThePayloadThisRequestIsServedWith` — sees an earlier `UpdateSession`; returns
  `ErrSessionRevoked` for a session revoked on this request. Red when Session reads the cookie
  instead of the request-scoped payload.
- `TestUpdateSessionIf` — declined: no cookie, no change visible (slice elements included); applied:
  cookie written, change visible. Red when the bool is ignored or the copy is shallow.

## v0.30.0 — 2026-10-02

**Revalidation is deduplicated, a resolver soft-fail retries only the resolver, and `UpdateSession`
builds on the session this request was served with** (go-vai-oidc#19, #20 — found by atlas's
security review of adopting `ReresolveOnRevalidate`, atlas#742). Drop-in: no exported signature
changes; the cookie gains one omitted-when-zero field (`rra`) that older cookies decode as "no retry
pending", and an older library ignores.

### ⛔ The gaps

- **#19.1** — a resolver error on revalidation backed off `LastValidated`, so the retry 30 s later
  re-ran the **whole** path: a Keycloak refresh grant, then the resolver. An identity-backend (obol)
  outage therefore made every live session hit the IdP every 30 s instead of every
  `RevalidateInterval` — 10× the IdP load, caused by a different service.
- **#19.2** — the floor gated on the cookie the request carried, so N parallel requests past it made
  N grants and N resolver calls. Under refresh-token rotation the second use of the token is
  `invalid_grant`, which the library correctly reads as a sign-out: the session was ended by a race
  between its own requests.
- **#20** — `UpdateSession` rebuilt from the REQUEST cookie, and its later `Set-Cookie` won. After a
  revalidation on the same request it reverted the re-resolution (a removed member got the login-time
  memberships back), dropped a rotated refresh token (next revalidation: `invalid_grant`, signed
  out), and moved `LastValidated`/`Exp` backwards. `AccessToken` had the same defect.

### What changed

- **Resolver soft-fail:** the successful IdP check is recorded (`LastValidated = now`), `Exp` is
  still not slid, and only the resolver is retried, on its own anchor
  (`sessionPayload.ResolveRetryAt`, `json:"rra,omitempty"`), after the transport backoff (30 s, or
  half the interval when shorter). A successful retry clears it and slides `Exp` to
  `LastValidated + SessionTTL`, never past it; an ending answer ends the session as before. The
  retry is ignored when `ReresolveOnRevalidate` is off.
- **Per-process dedup:** the grant (+ re-resolution) and the resolver-only retry run through a flight
  group keyed on a SHA-256 of (subject, refresh token, validation anchor). Concurrent callers share the IdP's and the
  resolver's ANSWERS and each applies them to its own payload (a picked org survives) and writes its
  own cookie. The result is retained for 10 s so a straggler still carrying the old cookie is covered.
  The shared work runs detached from the leader's cancellation, bounded by 30 s; a waiter whose own
  request ends stops waiting and fails open. Not cross-replica.
- **Request-scoped session:** `RequireSession` / `OptionalSession` place the payload they served the
  request with on the context; `UpdateSession` and `AccessToken` mutate that payload (successive calls
  compound) and read the cookie only when no session middleware ran. When `OptionalSession` decided
  there is no session (e.g. revoked on this request), `UpdateSession` returns that error instead of
  resurrecting the session from the cookie.
- `obolresolver.ClientVersion` = `go-vai-oidc/0.30.0`.

### Tests (each mutation-proven: reverting the fix turns the named test red)

- `TestRevalidate_ResolverSoftFailRetriesTheResolverNotTheIdP` — soft-fail, then a request 31 s
  later makes **no** second grant; the resolver is retried; recovery slides `Exp` only to the IdP
  check's bound.
- `TestRevalidate_ConcurrentRequestsShareOneGrantAndOneResolverCall` — 8 parallel requests plus a
  straggler against a rotating IdP: one grant, one resolver call, every request served, every cookie
  carrying the rotated token. Red on bypassing the flight group, and on zero retention.
- `TestUpdateSession_BuildsOnThePayloadTheMiddlewareServed` — `RequireSession` + a handler calling
  `UpdateSession` twice: the cookie carries the re-resolved memberships, the rotated refresh token,
  the new `LastValidated`/`Exp`, and both mutations.
- `TestRevalidate_ARetainedAnswerNeverServesALaterRevalidation` — the flight key includes the
  validation anchor, so a retained answer never stands in for a later due revalidation (red when the
  anchor is dropped from the key).
- `TestUpdateSession_DoesNotResurrectASessionRevokedOnThisRequest`,
  `TestAccessToken_UsesThePayloadTheMiddlewareServed`.
- `TestReresolve_ResolverErrorFailsOpenAndBacksOff` now pins the new anchors.

## v0.29.0 — 2026-10-01

**`obolresolver` forwards the admission kind to obol** (go-vai-oidc#16). Additive: the ensure request
gains an optional `admission` field; no exported function changes.

### ⛔ The gap

v0.26.0 told a `UserResolver` whether it serves a login or a revalidation, and `obolresolver` had
that fact but did not pass it on. obol's `POST /api/v1/identity/ensure` therefore could not tell a
5-minute `ReresolveOnRevalidate` call from a real sign-in, and a consumer turning that flag on would
have obol file one fabricated sign-in per session per interval (obol ADR-366, obol#151).

### What changed

- `IdentityEnsureRequest.Admission` (`json:"admission,omitempty"`), set from
  `vaioidc.AdmissionFromContext(ctx)`: `"login"` or `"revalidation"`, and **omitted** for a context
  the library did not build (the resolver must not guess a kind).
- obol **≥ 3.366.0** (ADR-376) skips its sign-in side effects on `revalidation`. An older obol's
  lenient decoder ignores the field, so the release is safe ahead of the obol rollout.
- `ClientVersion` = `go-vai-oidc/0.29.0`.
- Test: `TestEnsureBodyCarriesTheAdmissionKind` (both kinds, plus the bare context asserted ABSENT
  from the raw body). Mutation-probed: sending `""` instead of the context's kind turns it red.

## v0.28.0 — 2026-09-30

**Step-up: `max_age` at `/auth/login`, `User.AuthTime`, and `RecentlyAuthenticated`.** Additive: a
consumer that does nothing is byte-identical except that sessions now also carry `auth_time`
(an omitted-when-zero cookie field) and `/auth/login` refuses a *malformed* `max_age` with 400 — a
parameter it previously dropped.

### ⛔ The gap

A sliding session (v0.19.0) proves the person is still signed in, never *when they last
authenticated*. `/auth/login` forwarded only `kc_idp_hint` and `prompt`, `User` had no `auth_time`,
and nothing compared the two — so a consumer could not demand a fresh sign-in before a dangerous write
(obol HARBOUR -15c: a system-admin writing a platform credential).

### What changed

- **`/auth/login?max_age=N`** — validated (plain non-negative integer seconds, ≤ 10 digits,
  ≤ 2147483647; else **400**, never dropped) and forwarded to the authorization request. A
  `vai_oidc_max_age` marker cookie carries `max_age` and the login's start to the callback; an
  ordinary login clears a stale one.
- **The callback enforces OIDC Core §3.1.3.7 rule 13** when `max_age` was requested: `auth_time`
  REQUIRED, and no earlier than login start − `max_age` − `AuthTimeSkew` (30 s). Refusal = the
  existing callback failure (redirect to `LogoutRedirect`, no session), before the gates and the
  resolver.
- **`User.AuthTime time.Time`** from the verified ID token's `auth_time`; persisted as `aut`. It is
  written by the callback (captured before the resolver, so a resolver building a fresh `User` cannot
  drop it), `IssueSession` and `TestSessionCookie` — never by `fromUser`, so `UpdateSession` and
  re-resolution cannot move it (ledgered in `TestSessionCarriesEveryUserFieldOrLedgersWhyNot`).
- ⛔ **A revalidation refresh never advances it**: a refreshed ID token that verifies for the
  session's subject may fill an unknown or move it EARLIER; a later value is ignored, and no path
  sets it to now (`mergeRefreshedAuthTime`).
- **`RecentlyAuthenticated(u *User, window time.Duration, now time.Time) bool`** — false for nil, a
  zero `AuthTime`, or a non-positive window; a future `AuthTime` is accepted only within
  `AuthTimeSkew`.
- **`(*Auth).StepUpLoginURL(returnTo string) (string, error)`** — `<LoginPath>?max_age=0&redirect=…`;
  `returnTo` must pass the same same-origin rule as `redirect` (`ErrInvalidReturnPath` otherwise).
- New exported: `AuthTimeSkew`, `ErrInvalidReturnPath`. `ClientVersion` = `go-vai-oidc/0.28.0`.
- ⚠️ **Session compatibility:** a pre-v0.28.0 cookie decodes with `AuthTime` zero (unknown) — a
  step-up then asks for a login once. A v0.28.0 cookie read by an older binary ignores `aut`.
- Tests: `stepup_test.go`. Mutation-probed: accepting a missing `auth_time` reddens
  `TestAuthTime_CallbackVerifiesRequestedMaxAge`; adopting a later refreshed value, or stamping now on
  refresh, reddens `TestAuthTime_RefreshDoesNotAdvance`; skipping the callback check or dropping the
  callback's `Aut` write reddens the callback test.

## v0.27.0 — 2026-09-30

**`ContextWithAdmission`: a consumer can test its resolver's revalidation arm.** Additive.
`AdmissionFromContext`'s key is unexported, so before this only the library could build a context
that says `AdmissionRevalidation`: the one arm a sign-in side effect must skip was unreachable from a
consumer's unit test (found adopting v0.26.0 in obol, obol#151). `ContextWithAdmission(ctx, kind)`
builds it; the admission path now uses it too. `ClientVersion` = `go-vai-oidc/0.27.0`.

## v0.26.0 — 2026-09-30

**`AdmissionFromContext`: a UserResolver can tell a sign-in from a revalidation.** Additive: one
exported type, two constants and one function; no behaviour changes for a resolver that ignores it.

### ⛔ The defect

v0.25.0's `ReresolveOnRevalidate` re-runs the consumer's `UserResolver` every `RevalidateInterval`,
through the same admission path as the login callback — and gave the resolver no way to know which
one was asking. A resolver with SIGN-IN side effects therefore performed them every interval, for
every live session. obol's resolver files an `org.oidc_login` audit row and a curated evidence
entry, and accepts pending invites: turning the flag on would have fabricated one "sign-in" per
session every 5 minutes onto a tamper-evident legal record.

### What changed

- **`type Admission`**, `AdmissionLogin` (the callback) and `AdmissionRevalidation` (re-resolution).
- **`AdmissionFromContext(ctx) Admission`** — read it inside the resolver. It answers `""` for a
  context the library did not build (a resolver called by the consumer's own code); treat that as
  neither kind.
- The admission function places the kind on the context it hands the resolver; the callback passes
  `AdmissionLogin`, re-resolution `AdmissionRevalidation`.
- `ClientVersion` = `go-vai-oidc/0.26.0`.
- Test: `TestAdmissionKindReachesTheResolver` drives the REAL callback and the real revalidation
  path. Mutation-probed: passing the wrong kind at the callback turns it red.

### Adopting it

A resolver with sign-in side effects: perform them only when
`vaioidc.AdmissionFromContext(ctx) == vaioidc.AdmissionLogin`, then set `ReresolveOnRevalidate`.

## v0.25.0 — 2026-09-29

**`ReresolveOnRevalidate`: an org or role change in the identity backend reaches a live session.**
Additive and backward-compatible: one new config field, default false, no exported API changed —
with the field unset every consumer is byte-for-byte v0.24.0.

### ⛔ The defect

`UserResolver` ran at the login callback only, and `maybeRevalidate` refreshed tokens without ever
re-asking it. Since v0.19.0 made sessions sliding, a session's `OrgID`, `Memberships`, role and
resolver-set claims were a snapshot taken at login and kept for the whole SSO session: a person
demoted or removed in the identity backend (obol) kept the login-time answer.

### What changed

- **`Config.ReresolveOnRevalidate`** (default false). On every SUCCESSFUL revalidation grant the
  identity is rebuilt — from the refreshed `id_token` when the provider returned one, verified by the
  callback's own verifier and used only when it names the session's subject, else from the session's
  stored identity stripped of `OrgID`/`Memberships` — and passed through the SAME admission function
  the callback now calls (`RequireEmailVerified` → `RequireEmailDomain` → `UserResolver`).
  - A `User` **replaces** the session's user-visible fields exactly as the callback stores them, and
    the cookie is re-stamped. One deviation: an `OrgID` picked after login via `UpdateSession` is
    kept while it is still one of the new `Memberships`.
  - An org-less `User` (no `OrgID`, no `Memberships`) is applied as-is — what the callback stores —
    **except** when its `Landing` redirects: at login that answer sends the browser to the funnel,
    revalidation cannot navigate, so the session is ended and the next login lands there.
  - `(nil, nil)` or a gate refusal — the callback refuses that login — **ends the session**
    (cookies cleared, `ErrSessionRevoked` internally, the same answer as `invalid_grant`).
  - A resolver **error fails OPEN**: old fields kept, WARN
    `re-resolution on revalidation failed; … kept (fail-open)`, refreshed tokens persisted, `Exp` not
    slid, next attempt backed off through `persistBackoff`.
- `New()` refuses `ReresolveOnRevalidate` without `RevalidateInterval` or without `UserResolver`
  (inert otherwise).
- The callback's gate + resolver block moved into `admitIdentity` (`admission.go`); its log lines
  are unchanged.
- Tests (`reresolve_test.go`, fake IdP + fake resolver): changed answer lands (both input sources),
  flag off never calls the resolver, resolver error keeps the fields and backs off, each empty
  answer applied as the callback applies it (driven through the real callback beside it), picked
  org kept/replaced, gate refusal ends the session, `RequireSession` serves the new org on the same
  request, config refusals. Mutation-probed: removing the call, dropping the answer, ignoring the
  outcome, failing closed on an error, and ignoring the flag each turn tests red.
- `ClientVersion` = `go-vai-oidc/0.25.0`.

### Adopting it

`cfg.ReresolveOnRevalidate = true` beside an existing `RevalidateInterval` and `UserResolver`. It
adds one resolver call per session per interval; size the interval against the identity backend.

## v0.24.0 — 2026-09-28

**`RequireEmailVerified`, the ONE staff predicate, and path-prefix mounts documented** (go-vai-oidc#10,
vaik8s MASTERPLAN-PORTAL §R rows 2/3/7–8). Additive and backward-compatible: new fields, a new
middleware, no exported API changed, every new behaviour opt-in.

### ⛔ The defect

`RequireEmailDomain` matched the `email` claim's domain and never read `email_verified`, and `User`
had no field for it. Realm `vaudience` brokers Microsoft for **any** Entra tenant, where a tenant
admin can set any `mail` ("nOAuth"), so a domain match was not an identity check — only the realm's
`verifyEmail: true` stood in the way. And three staff surfaces (obol `/console`, vaisite admin,
conduit admin) were each about to hand-roll the same security predicate.

### What changed

- **`User.EmailVerified`** from the ID token's `email_verified` claim (bool, or the string
  `"true"`; anything else — absent, null, `"yes"` — is false, never inferred). Persisted in the
  session (`ev`); ⚠️ a pre-v0.24.0 cookie decodes it as false, so gates that read it fail CLOSED
  until the next login.
- **`Config.RequireEmailVerified`** (default false): the callback refuses a login without
  `email_verified=true` → `LogoutRedirect`, WARN reason `email_not_verified`, before the domain gate
  and before `UserResolver`. **`New()` logs a WARN when `RequireEmailDomain` is set without it** —
  the recommended combination, not forced, because forcing it on upgrade is not opt-in.
- **`StaffPolicy` / `VAIStaffPolicy()` / `StaffPolicy.Check` / `User.IsStaff` /
  `Auth.RequireStaff(policy)`** — operator ruling D2: session AND `email_verified` AND the parsed
  address's domain equals `vaudience.ai` exactly (`evilvaudience.ai`, `x.vaudience.ai`, display-name
  forms and anything `net/mail` cannot parse as a bare address all fail) AND realm role
  `obol-system-admin` OR `vai-business-manager`. `RequireStaff` includes `RequireSession` (no session
  → the same login redirect / 401), refuses a non-staff user with 403 JSON (or
  `StaffPolicy.Forbidden`), and an invalid policy is logged at ERROR and refuses everyone.
  Exported constants `StaffDomainVAudience`, `RealmRoleObolSystemAdmin`,
  `RealmRoleVAIBusinessManager`; errors `ErrEmailNotVerified`, `ErrNotStaff`, `ErrStaffRoleMissing`,
  `ErrStaffPolicyInvalid`.
- **README: "Mounting under a path prefix"** — the one seam (`CallbackURL`, `LoginPath`,
  `PostLoginRedirect`, `LogoutRedirect`, `CookiePath`, a per-product `CookieName`), the resulting
  `redirect_uri` that must be registered in the realm, and ⛔ why the proxy must not strip the prefix.
- Tests: `staff_test.go` drives signed ID tokens through the real callback and `RequireStaff` — an
  unverified in-domain token is refused at login, a verified in-domain user without a role gets
  403, and a staff login succeeds; `TestPathPrefixMount` pins the redirect_uri and cookie paths.
- `ClientVersion` = `go-vai-oidc/0.24.0`.

### Adopting it

Staff surfaces: `r.Use(auth.RequireStaff(vaioidc.VAIStaffPolicy()))` in place of a hand-rolled role
check. Any consumer with `RequireEmailDomain` set: add `RequireEmailVerified: true`.

## v0.23.2 — 2026-09-28

**`/auth/logout` names the client on every end-session URL.** A behaviour fix; no API or config
change (`buildLogoutURL` is unexported).

### ⛔ The defect

`handleLogout` sends `id_token_hint` from the session cookie and `post_logout_redirect_uri` from
config — and no `client_id`. When the browser holds **no session cookie** (a person arriving at a
public page such as obol's `/app/closed-beta` from another product, or an expired cookie), there is
no hint, so the provider cannot tell whose post-logout list to validate the redirect against:
Keycloak answers **HTTP 400** and the SSO session stays standing, so the next "Sign in" silently
returns the same account (obol ADR-197).

### What changed

- `client_id=<Config.ClientID>` is sent on **every** end-session URL, with or without a hint.
  RP-Initiated Logout 1.0 §2 defines it for the hint-less case and permits it beside a hint (the OP
  checks it against the hint's `aud`, which this client's own ID token satisfies); always sending it
  is one branch fewer and correct in both arms. The provider still validates the redirect against
  the client's registered list.
- `TestBuildLogoutURL` is now a table (with / without a hint / no redirect);
  `TestHandleLogout_NoSessionStillNamesTheClient` drives the handler with no cookie.
- `ClientVersion` = `go-vai-oidc/0.23.2`.

### Measured live on styx Keycloak (realm `vaudience`, client `obol-admin`, 2026-09-28)

| Request to the end-session endpoint | Status |
|---|---|
| (a) `post_logout_redirect_uri` only (the pre-v0.23.2 no-session URL) | **400** |
| (b) `client_id=obol-admin` + the same `post_logout_redirect_uri` | **302** → the registered portal URL |
| control: `client_id=nosuchclient` + the same redirect | 400 |
| control: `client_id=obol-admin` + an unregistered redirect | 400 |

(b) answered 302 rather than a confirmation page because the probe carried no SSO cookie, so there
was no session to confirm ending. The controls show `client_id` narrows validation and loosens
nothing.

## v0.23.1 — 2026-09-28

**An empty membership set is admitted only when the landing will actually redirect.** A behaviour
tightening; no API or config change.

### ⛔ The defect (security review)

Since v0.18.0, `obolresolver`'s zero-membership arm admitted the user whenever `landing != nil` —
including when `admitLanding` had **cleared** the URL (a host outside `AllowedLandingHosts`, a bad
scheme, userinfo) and when the decision never redirects (`ready`, or a value this version does not
know). `RedirectTarget()` then answered false and the login finished on the consumer's own
destination with `OrgID == ""` — an org-less session, which several fleet services read as **all
tenants**. obol from 3.346.0 answers JIT-off users with `memberships: []` plus a landing, which makes
this arm reachable in production.

### What changed

- The arm admits the empty set only when `landing.RedirectTarget()` answers ok — the existing
  predicate, no second copy. Otherwise the pre-v0.18.0 contract applies unchanged:
  `AllowEmptyMembership` admits the user (Landing still attached, OrgID empty), else `(nil, nil)`.
- `TestLanding_EmptyMembershipsNeedALandingThatRedirects` pins it; the closed_beta admission test's
  refused-URL cases now expect a rejection.
- `ClientVersion` = `go-vai-oidc/0.23.1`.

## v0.23.0 — 2026-09-28

**`closed_beta` is a redirect landing decision.** Additive and backward-compatible: one new constant,
one new exported predicate, no config.

### ⛔ The defect

obol (GANGWAY G-03, ADR-360, obol#132) serves a fourth landing decision on
`/identity/ensure`, `closed_beta`, in exactly the population that would otherwise get `onboarding`
— a verified person with no real organization — on a deployment configured to admit no new
companies. Its `landing_url` is an absolute URL on obol's origin (`/app/closed-beta`, a public page)
and `memberships` is `[]`. v0.22.0 treated the value as unknown, which is correct forward-compatibly
and wrong here: `admitLanding` dropped the URL, `RedirectTarget` answered false, and because a
non-nil landing makes an empty membership list admissible, the login finished **org-less on the
consumer's own destination**, which then refused the person with a raw error instead of the page
telling them why.

### What changed

- **`LandingDecisionClosedBeta = "closed_beta"`**, a redirect arm.
- **`LandingDecisionRedirects(decision) bool`** — the ONE list of decisions that send the browser to
  `Landing.URL`. `Landing.RedirectTarget` and `obolresolver.admitLanding` each carried their own
  switch before; a new arm added to one only would either redirect to an unvalidated URL or validate
  a URL nothing follows. Both now call the predicate.
- `closed_beta`'s URL goes through the same admission as every redirect arm: absolute http(s), a
  host, no userinfo, `AllowedLandingHosts` when configured.
- The callback appends `consumer_return_to` to the closed-beta URL exactly as for onboarding.
  Harmless and deliberately not special-cased: the page is public and may ignore it, and it keeps
  the callback free of a per-decision branch.
- An unknown decision still never moves the user (its test now uses `future_decision`).
- `ClientVersion` = `go-vai-oidc/0.23.0`.

## v0.22.0 — 2026-09-23

**Session sync no longer signs out sessions minted by `IssueSession` (inline / ROPC login).**
Additive and backward-compatible: one new `SessionSyncResult`, one new internal payload field, no
exported API removed or changed, no config.

### ⛔ The defect

`Auth.IssueSession` mints a session from an alternate grant — ROPC behind an inline login form, the
`inline_enabled` path in atlas and stele. The credential exchange happens **server-side**, so the
browser holds **no provider SSO cookie by construction**. With `SessionSyncEnabled`, the sync
iframe's `prompt=none` request therefore always received `login_required`; `handleSyncCallback`
treated that as the explicit verdict `signed_out` and **cleared the session**. Enabling session sync
on any deployment that uses inline login signed every inline session out on the first focus,
visibility or timer tick — for atlas, whose browser gate signs in inline, that is the whole gate
going red in a way that reads as an auth outage. Found while wiring atlas#661 onto the one-logout
floor.

⭐ `login_required` for such a session is not a verdict about it: the browser never had a provider
session to lose. Revalidation already failed OPEN for these sessions (no refresh token); sync is now
consistent with it.

### What changed

- **`sessionPayload.Src`** (JSON `src`, `omitempty`). `IssueSession` writes `"src":"grant"`; the
  redirect callback writes nothing, so a redirect-login cookie is byte-for-byte the shape a
  pre-v0.22.0 build wrote, and every old cookie decodes as "redirect" and behaves identically.
- **`SessionSyncNotApplicable` (`"not_applicable"`)** — answered, with nothing touched, when a
  grant-minted session meets `login_required` / `interaction_required` / `consent_required` /
  `account_selection_required`. Logged at Debug (it is the expected answer on every focus).
- **A grant-minted session is compared on `sub` alone.** Its `sid` names the server-side session
  the ROPC grant created, which the browser never joined, so it can never equal the browser's;
  comparing it would turn the same person's own SSO sign-in into `switched` — the original defect
  in a different costume.
- **On `unchanged`, a grant-minted session slides but is not re-bound**: it adopts neither the
  browser's tokens (even with `RetainTokens`) nor its `sid`, and stays grant-minted. Adopting them
  would silently make revalidation and the next sync judge it by an SSO sign-in it was never
  minted from.
- **`sessionsync.js`** treats `not_applicable` exactly like `unchanged`: no reload, schedule kept.

### The `switched` decision, reasoned

If the browser DOES hold a provider session for a **different** `sub`, a grant-minted session is
still **cleared** (`switched`). Somebody else signing in to the provider at this browser is real
evidence that a different person is here — the shared-machine case this feature exists for — and it
does not depend on how the product session was minted. That is also why the round trip is **not**
short-circuited in `handleSessionSync` for grant sessions: a short-circuit would make this case
unreachable. For the same reason the served script does **not** stop on `not_applicable` the way it
stops on `disabled`: the answer can change (a sign-in in another tab), and the later `switched` is
the one thing sync can still tell such a session. The cost is one `prompt=none` round trip per
focus — the same a redirect-login session already pays.

### Tests

`sessionsync_grant_test.go`: grant session + each no-session code ⇒ `not_applicable`, not cleared;
grant + non-verdict ⇒ still `error`; grant + different `sub` ⇒ `switched`, cleared; grant + same
`sub`/different `sid` ⇒ `unchanged`, no sid/token adoption, still grant; a sidless grant session does
not self-heal a sid; a raw pre-v0.22.0 JSON cookie without `src` decodes and is still `signed_out`;
`src` is absent on the wire for redirect sessions; the script's `not_applicable` branch precedes the
reload branch and only returns. Revert-checked: removing the grant branch fails the decisive test;
making it unconditional fails `TestSyncCallback_LoginRequiredClearsTheSession` and the pre-v0.22.0
cookie test; dropping the marker in `IssueSession`, comparing `sid` for grant sessions, adopting
tokens, and reloading in the script each fail at least one named test.

### Release info for users / marketing

People who sign in with the inline username/password form stay signed in when a product enables the
new "one logout" browser sync. Previously, turning that sync on would have signed those people out
within seconds of their next click back into the tab. Signing in as a different person at the
identity provider in the same browser still signs the previous person out of the product, as
intended.

### Release info for devs

- **Consumers: nothing to do but bump the pin.** No config, no API change. `IssueSession` marks what
  it mints automatically.
- ⚠️ **Cookies issued by an older build carry no marker**, so an inline-login cookie minted before
  the bump is still signed out by sync until its holder signs in again. Bump **before** (or with)
  enabling `SessionSyncEnabled` on a deployment that uses inline login.
- A hand-written sync client (the README's `<details>` snippet) already ignores unknown results, so
  it handles `not_applicable` correctly without change; one that switches exhaustively on the
  result should add it as a no-op.
- `obolresolver.ClientVersion` moves to `go-vai-oidc/0.22.0` (a new `sdk_contract` label value on
  obol's consumer metric as consumers adopt; nothing to do).

## v0.21.1 — 2026-09-22

**The vulnerability gate now analyses the toolchain the pin selects.** No library change: no
exported API moves, no behaviour changes, nothing for a consumer to adapt to. Closes
**go-vai-oidc#9**'s open half.

### ⛔ The defect was measured twice, in two different places, with the same shape

go-vai-oidc#9 found it first in CI: `go.mod`'s `toolchain` directive exists — by its own
comment — to select a patched 1.25.x that is govulncheck-clean, and the GitHub Actions job that
verified it used `setup-go` with `go-version: '1.25'`, which resolves to whatever patch the
runner has and **ignores the directive entirely**. It scanned a newer stdlib than the pin
selects and reported clean indefinitely while the pin aged behind it.

⛔ **The local gate that replaced GitHub Actions reproduced the identical defect one box over,
and the issue was closed on the belief that it had not.** `GOTOOLCHAIN` defaults to `auto`,
which takes the **maximum** of the module's requirement and whatever Go is installed — so
`make vuln` on any developer machine with a newer toolchain analysed a stdlib the pin does not
select.

⚠️ **It is asymmetric, and that is what makes it quiet.** The gate can only ever be *more* up
to date than the artifact, never less, so it fails **open**, forever, behind a green run.

⭐ The general shape, in the issue's own words: *the check and the thing being checked were
never the same artifact.*

### What changed

- **`make vuln` runs the scan with `GOTOOLCHAIN=$(TOOLCHAIN_PIN)`**, where `TOOLCHAIN_PIN` is
  **derived from `go.mod` with `awk`**, never written out. A literal would be a second copy of
  the pin inside the one target whose job is to prove the pin is honoured.
- ⭐ **The scanner build and the analysis use DIFFERENT toolchains, deliberately.** Conflating
  them is what the first attempt at this fix got wrong: govulncheck v1.8.0 itself requires
  Go ≥ 1.26, so forcing the module's pin on the tool build fails outright. The scanner is built
  with the default toolchain; the **analysis** runs at the pin. `govulncheck` reports the Go
  version it analysed, so the claim is checkable rather than asserted — the gate now prints it.
- **The scanner version pin is binding.** The target used to check only that `govulncheck`
  existed on `PATH`, so `GOVULNCHECK_VERSION` was documentation and whatever the developer
  installed last is what ran — the exact shape forgebox paid for once with `golangci-lint`. It
  is now `go install`ed at the pinned version into a repo-local `.tools/`. Pin moved
  **v1.1.4 → v1.8.0**, which is what was actually in use.
- **An empty `toolchain` directive fails the target** rather than silently scanning at `auto`.

### The proof

Rolling the pin back to the stale `go1.25.12` that go-vai-oidc#9 measured makes the gate
**fail**, on a box whose local toolchain is `go1.25.13` — where the old target reported clean:

```
$ sed -i 's/toolchain go1.25.13/toolchain go1.25.12/' go.mod && make vuln
    Found in: net/http@go1.25.12
    Fixed in: net/http@go1.25.13
Your code is affected by 4 vulnerabilities from the Go standard library.
make: *** [Makefile:117: vuln] Error 3
```

### Guards, and the one that was too weak

Four tests in `toolchainpin_test.go` pin the properties above, each mutation-proven.

⛔ **The first version of `TestVulnGateUsesThePinnedToolchain` did not catch its own mutation.**
It searched the whole Makefile for `GOTOOLCHAIN=$(TOOLCHAIN_PIN)`, and removing it from the
**scan** line left the guard green — because the neighbouring `govulncheck -version` line, which
exists only to *print* what was analysed, still carried the string. **A guard satisfied by a
line other than the one that matters** is the failure mode this whole file is about, rebuilt
inside the file. It now locates the single scan invocation (excluding `-version` and every
`echo`) and **fails rather than guessing** when it cannot find exactly one.

### ⚠️ One thing a consumer DOES see

`obolresolver.ClientVersion` moves to `go-vai-oidc/0.21.1`, because this repository's own guard
ties it to `versions.yaml` and fails the build otherwise. That string is the `sdk_contract`
label on obol's `obl_consumer_sdk_total{service_id,sdk_contract}`, which obol bounds into a
closed vocabulary — so a new label value appears there when consumers adopt. Nothing to do; it
is the mechanism working.

### Not done, deliberately

**The pin is kept, not dropped.** go-vai-oidc#9 offered dropping it as an option, on the ground
that the consumer's own toolchain is what actually protected everyone. That is true and it is
still not a reason: `GOTOOLCHAIN=auto` takes the maximum, so the pin binds **only** when the
environment is OLDER than it — a container build, a fresh CI image — which is precisely the case
it was written for. What was wrong was never the pin; it was that nothing checked it.

## v0.21.0 — 2026-09-11

**The BROWSER half of session sync is now owned by the library**, and the one failure mode it has
reports itself to a server log for the first time.

### `GET <mount>/session/sync.js` — one owner for the client script

v0.20.0 shipped the server half and left the client half to consumers. The first consumer wrote 158
lines of JavaScript, and **eight more doors were queued to receive a copy of it**.

⛔ **That is the worst possible place in this system for N hand-written producers.** The browser half
is precisely the half with NO SERVER-SIDE SIGNAL: a copy that drifts, or one never updated when a
verdict is added, fails in a browser console and nowhere else — on the product with the strictest
CSP, which is the one most likely to need the fix. A consumer's whole client-side opt-in is now one
`<script src>` tag, and a library fix reaches every door with a pin bump instead of nine hand-edits.

⭐ **The endpoints inside the script are DERIVED FROM THE REQUEST PATH, never configured.** The path
the browser used to fetch the script is, by construction, the path that resolves to this router, so
trimming the known suffix yields the consumer's real mount whatever prefix it chose. A configured
mount would be a second producer of a value the router already knows, and getting it wrong produces
an iframe that loads a 404 and reports nothing.

⛔ The derived prefix is **validated against a charset before it is templated into JavaScript**, and
escaped on top of that. Every character the escaper handles is already refused by the validator —
both exist because the alternative is a comment asserting that the other one is enough.

⚠️ It assumes the browser-visible path equals the server-visible path. That holds here by decision
(products are SUBDOMAINS, not paths), but a consumer behind a path-stripping proxy must not use it.

⚠️ `SessionSyncScriptSuffix` is exported so a consumer COMPOSES its script tag rather than
transcribing the route.

### `POST <mount>/session/sync/blocked` — the signal the browser half never had

⭐ **Every way session sync can fail in a browser is otherwise console-only**: a missing `frame-src`
directive on the parent page, a consumer middleware that overwrites the sync document's CSP, an
`X-Frame-Options` header forbidding the frame, a provider that renders instead of redirecting. Each
leaves the product serving the PREVIOUS USER with every server-side signal green — the exact shape
that cost this fleet two silent outages. After three consecutive runs that reach no verdict, the
script stops and reports; the server logs one WARN naming what to check.

⛔ **It requires a session to log anything.** An unauthenticated POST that writes a WARN line is a
log-flooding primitive any page on the internet can aim at this origin, and a signed-in person is
also the only population whose report means anything.

⚠️ **It always answers 204**, session or not: a status code that discriminates tells an
unauthenticated caller whether a cookie it holds is valid.

### Notes

- Both routes are registered UNCONDITIONALLY and both joined `SkipPaths()` **with** the routes
  themselves — the recorded rule, because an auth route charonmw does not skip is an auth route
  nobody can reach, and the symptom is indistinguishable from the feature not working.
- 5 mutations, all caught, all compile-verified — including one that renames a template token so the
  replacer silently no-ops, which every other test in the file is blind to on its own.
- ⚠️ **A consumer still owns its CSP.** `frame-src 'self' <AuthorizationOrigin()>` lives on the
  consumer's page and no library can write it. That is why the beacon exists.

## v0.20.2 — 2026-09-11

**`Auth.AuthorizationOrigin()`** — the scheme://host the browser is actually sent to, read from the
DISCOVERED authorization endpoint.

⛔ It exists because `SessionSyncEnabled` requires `frame-src 'self' <provider origin>` on the
consumer's own pages, and the obvious consumer-side derivation — the configured `KeycloakURL` — is
WRONG on this fleet and invisibly so: services reach Keycloak through a cluster-internal Service
name while Keycloak stamps PUBLIC URLs into its own discovery document (`--hostname=https://auth.…`,
DC-PORTAL-HOSTARG-01). A CSP built from the configured URL would name a host the browser never
visits, the iframe's provider hop would be blocked, and the only report would be a browser console.

⚠️ Returns "" rather than guessing when the endpoint is absent or unparseable. A consumer must read
"" as "do not enable session sync", never as "no restriction needed".

⛔ **The first guard for this was VACUOUS and the mutation SURVIVED**: the fixture served discovery
and the authorization endpoint from ONE host, so reading the configured URL gave an identical
answer. That is the production shape inverted — the two differ in the fleet and agree only in a lazy
fixture. The fixture now uses two hosts and the mutation is caught.


## v0.20.1 — 2026-09-11

**The sync document could never have been framed, and nothing server-side would have said so.**
Found by integrating v0.20.0 against its first consumer rather than by reading it.

werkzeuge sets `X-Frame-Options: DENY` on every response from a global security middleware. That
header is legacy and absolute — the browser refuses to render the document in a frame AT ALL,
including a frame on its own origin created by the very page the header protects. ⚠️ And the refusal
is reported to a browser console and NOWHERE ELSE, so session sync would simply never report, on
every product, with every server-side signal green.

The sync response now sets `X-Frame-Options: SAMEORIGIN`, which wins because a handler writes
headers after the middleware that wrapped it. ⚠️ SAMEORIGIN, never a removal: the document must
still be unframeable by a foreign origin, which is also what its own `frame-ancestors 'self'` says.
Mutation-verified.

⛔ **The consumer half cannot be fixed from here and is now loud in the README**: the parent page's
CSP needs `frame-src 'self' https://<provider-origin>`, because the iframe *navigates to the
provider and back* and CSP checks every navigation in a frame. With no `frame-src`, `default-src
'self'` applies and the provider hop is blocked — silently, in the same console-only way.


## v0.20.0 — 2026-09-11

**Signing in as somebody else is now noticed.** The identity half of the fleet's "one logout"
design (§C of `docs/PORTAL-ONE-LOGOUT.md`), and the answer to a live walk that found the previous
release working exactly as designed while the operator watched two products serve two different
people.

Additive: `SessionSyncEnabled` defaults to false, which is pre-v0.20.0 behaviour exactly. A
consumer that changes nothing performs no new network calls and behaves identically.

### The gap v0.19.0 could not close

v0.19.0 made a product session DERIVED from the provider session by asking the token endpoint, on a
floor, whether the session behind the cookie was still alive. That answers **liveness**. It cannot
answer **identity**:

> sign in as A on one product, then sign in as B at the provider, and the first product keeps
> serving A — with revalidation enabled, passing, and correct.

The refresh grant is bound to A's SSO session. Signing in as B mints a NEW session and swaps the
browser's identity cookie; it does not terminate A's, which survives to its own idle timeout. So the
floor asks *"is A alive?"*, Keycloak truthfully answers *"yes"*, and the refreshed tokens come back
carrying A's `sub`.

⛔ **NO INTERVAL FIXES THIS, and that is the finding worth carrying.** Polling faster asks the same
question more often and gets the same answer; it also multiplies token-endpoint load and makes the
fail-open classification far more dangerous under an outage. The axis is the QUESTION, not the
frequency.

### The mechanism

Only a request that travels through the BROWSER carries the browser's provider cookie. An
authorization request with `prompt=none` is exactly that: the provider answers from the browser's
current SSO session or refuses explicitly, and never renders a login form.

```go
cfg.SessionSyncEnabled = true   // GET <mount>/session/sync
```

Six verdicts, of which `switched` was previously unrepresentable anywhere in the fleet:
`unchanged` · `switched` · `signed_out` · `no_session` · `disabled` · `error`.

⭐ **It requires NOTHING of the realm.** The silent request reuses the consumer's already-registered
`CallbackURL`. Every realm client in this fleet registers an EXACT redirect URI — not a wildcard —
so a dedicated `/session/sync/callback` route would have been a nine-client realm migration coupled
to a library release, on the one field measured as deciding whether a login works at all. The price
is a marker cookie (`vai_oidc_sync`) and a dispatcher at the top of the shared callback; that trade
is deliberate and is the first thing to re-examine if the callback grows a third mode.

### The rules that make it safe rather than dangerous

1. ⛔ **Fail CLOSED only on an explicit verdict.** `login_required`, `interaction_required`,
   `consent_required` and `account_selection_required` are the provider saying "there is no session
   here". A transport failure, a 5xx, a state mismatch, or `invalid_client` from a rotated secret is
   the provider failing to answer — each fails OPEN. The enumeration is deliberately CLOSED: a
   default-closed rule would turn every future provider error code into a fleet-wide logout.
2. ⛔ **A mismatch CLEARS, it never re-mints.** A tab must not change owner underneath unsaved work.
   The strictness costs the user nothing: the browser still holds the new SSO session, so their next
   sign-in click returns without a credential prompt.
3. ⛔ **An absent `sid` is NOT a mismatch.** Every session minted before v0.20.0 carries none, and
   treating absent as different would sign out every logged-in user on the first sync after an
   upgrade — a library bump presenting as a fleet-wide logout, the single worst failure this code
   could have. The comparison degrades to `sub`, and the session self-heals its `sid` on that sync.

### `sid` is the new field, and it is not an alias for `sub`

`User.SessionID` and `sessionPayload.Sid` carry the provider's SSO session id (the ID token's `sid`
claim). `sub` identifies the PERSON; `sid` identifies the SIGN-IN. A person who signs out and back
in keeps their `sub` and gets a new `sid` — so every product still holding a cookie from the OLD
sign-in holds a session the provider no longer knows about, which `sub` alone can never reveal.

### The verdict document reports twice, on purpose

A `postMessage` to `window.parent` (target origin derived from `window.location.origin`, never
`"*"`), and `<html data-vaioidc-sync-result="…">`. The postMessage needs an inline script and
therefore a CSP that permits it; the document serves its own minimal policy with a per-response
nonce, but a consumer whose middleware OVERWRITES `Content-Security-Policy` strips that **silently**
— a CSP violation is reported to a browser console and nowhere else. The data attribute needs no
script and survives it.

### Fixed on the way

- ⛔ **`ClientVersion` read `go-vai-oidc/0.18.0` against a 0.19.0 manifest**, with its own guard
  (`TestClientVersionMatchesTheManifest`) RED on `main`. v0.19.0 was tagged over a failing test, so
  every obol request since has identified itself as the previous release. Now `0.20.0`.

### Verification

Eight mutations, each caught and each compile-verified: the `sid` comparison deleted; an absent
`sid` treated as a mismatch; the error classification defaulted closed; `prompt=none` dropped; the
postMessage target widened to `"*"`; a state mismatch made to sign out; the callback dispatcher
inverted; the CSP nonce made constant. ⚠️ The naive form of the last one does not compile
(`imported and not used`), which prints FAIL identically to a caught mutation — it was re-run in a
compilable shape.

## v0.19.0 — 2026-09-10

**Signing out of one product now signs you out of the others.** Option B of the fleet's "one logout"
design: a stateless, refresh-backed revalidation floor. Pays **DC-PORTAL-SIBLINGSESSION-01**.

Additive: `RevalidateInterval` defaults to zero, which is the pre-v0.19.0 behaviour exactly. A
consumer that changes nothing performs no new network calls and behaves identically.

### The gap

A product session was an **independent copy** of an authentication that happened once.
`RequireSession` decrypted the cookie, checked `Exp`, and never re-contacted the IdP. Signing out of
one product terminated the Keycloak SSO session and cleared that product's own cookie — and the
**five sibling products kept serving that person with full access until their own cookies expired**,
up to `SessionTTL` (24 h by default), with every health signal green throughout.

⛔ **Nothing else in the stack closed it either, and the reassuring backstop was refuted by
measurement.** There is no session store to invalidate; cookies are host-only, so no sibling can see
them; and the downstream authorization broker verifies tokens OFFLINE against cached JWKS, with no
introspection and no revocation list. The browser path carries no Keycloak bearer at all. Nothing
anywhere re-asked the IdP whether the person was still signed in.

### The mechanism

Keycloak invalidates refresh tokens bound to an SSO session when that session ends. So a
`refresh_token` grant is a QUESTION with a meaningful answer, and asking it on a floor converts the
product session from an independent copy into something DERIVED from the IdP session — which is what
"one login" means.

```go
cfg.RetainTokens = true
cfg.RevalidateInterval = 5 * time.Minute
```

Three consequences, and only the first is the headline: sign-out propagates within one interval;
**the session becomes sliding** (before this, `Exp` was absolute — set once at login and never
moved); and a successful refresh is itself an IdP interaction, so it resets `ssoSessionIdleTimeout`
and stops the product cookie and the SSO session expiring on independent, inverted clocks.

⭐ **No ceiling is introduced here.** The absolute bound is the realm's `ssoSessionMaxLifespan`: past
it a refresh grant fails regardless of what this library believes, and the failure arrives on the
same `invalid_grant` path. A second ceiling in the library would be a second owner of one policy.

### The three rules that make it safe rather than dangerous

1. ⛔ **Fail CLOSED only on an explicit verdict.** `invalid_grant` is the IdP saying "this session
   ended". A transport error, a 5xx, or any other OAuth2 error code is the IdP failing to answer,
   and each fails OPEN. This matters more than the feature: `invalid_client` is a **rotated or wrong
   client secret**, and failing closed on it would log out every user of a service at the moment of
   a credential rotation — a symptom that reads as a security incident rather than a config error.
2. ⛔ **Ask the IdP, never the local clock.** The refresh is FORCED (`forcedRefresh`), not routed
   through `oauth2.TokenSource`'s expiry check, whose documented semantics return a still-valid
   token **with no network call**. Built on that, a "revalidation" would answer "still signed in"
   from a purely local check — the self-deceiving ping the design forbids, one that keeps the
   product session alive while the IdP session dies underneath it, WIDENING the divergence it was
   added to close. The mechanism is deliberate: a token with an empty `AccessToken` is never
   `Valid()`, so the refresh path is always taken.
3. ⚠️ **An unrevalidatable session is kept, not killed.** A session issued before token retention
   carries no refresh token, so there is no question to ask. Killing it would mean a library upgrade
   signs out everyone currently logged in. It is kept and expires on its own `Exp` — a bounded
   transition window of at most one `SessionTTL`.

### Added

- **`Config.RevalidateInterval`** (`time.Duration`, default 0 = off). ⛔ `New()` REFUSES it without
  `RetainTokens`, and refuses it at or above `SessionTTL`. Both refusals exist because the
  misconfiguration is invisible at every other layer: the config parses, `New()` succeeds, the pod
  boots, every login works, and the feature simply never runs. No log line and no metric
  distinguishes "revalidating every 5 minutes" from "revalidating never" — only the absence of a
  sign-out nobody was watching for.
- **`ErrSessionRevoked`** — the IdP's explicit verdict, deliberately distinct from
  `ErrTokenRefreshFailed` (which covers every refresh failure including transport errors).
- **`GET <mount>/session`** + **`SessionStatus`** — liveness for a hidden tab's ping and an SPA's
  401 trap. Always `Cache-Control: no-store`: a cached `authenticated: true` keeps a signed-out
  browser looking signed in for as long as the cache lives, reintroducing the exact divergence the
  endpoint detects. It carries no profile, no claims and no tokens — a liveness probe that leaks
  identity is an oracle for anything that can reach it. `revalidated_at` is the honest bound on the
  answer: liveness is only ever as fresh as the interval.
- **`sessionPayload.LastValidated`** — the anchor the floor is measured from. ⛔ A zero value is
  read as the session's ISSUE time (`Exp - SessionTTL`), never as the epoch: every session issued
  before this release carries zero, and reading those as "last validated in 1970" makes the floor
  overdue for all of them simultaneously, so the first request after a rolling upgrade fires a
  refresh grant for **every logged-in user at once**, against the IdP, at deploy time.

### Changed

- **`RequireSession` and `OptionalSession` both revalidate.** ⛔ Leaving it out of the OPTIONAL path
  would have been the more dangerous omission, not the safer one: that is the middleware every
  public-facing page runs under, so a signed-out person would keep being rendered as signed in —
  account menu, personalised chrome, "logged in as …" — across every product where they never
  navigated a gated route. A revoked session there simply becomes an anonymous request.
- **`SkipPathsWithPrefix` is now DERIVED from `SkipPaths`** instead of being a second hand-written
  copy. Adding `/session` is exactly the change that gets made in one list and forgotten in the
  other — and an auth route charonmw does not skip is an auth route nobody can reach, whose failure
  reads as a dead session rather than a blocked request. A new test walks the ACTUAL chi router and
  requires the two sets to match in both directions.
- **A successful login now records `LastValidated`.** The code exchange (and `IssueSession`'s
  alternate grant) IS an IdP interaction, so new sessions carry a recorded anchor rather than a
  derived one.

### Known limits, stated rather than discovered later

- ⚠️ **Concurrency on a realm that rotates refresh tokens.** Several requests arriving together
  after the floor elapses each perform their own grant. With `revokeRefreshToken = false` (this
  fleet's realm) that is harmless — the token is not single-use. With rotation ON, the losers of the
  race hold a token the winner invalidated and will fail their *next* revalidation with a spurious
  `invalid_grant`. The same hazard already existed in `AccessToken()`; this field makes it reachable
  on ordinary page loads rather than only on API-key minting.
- ⚠️ **`IssueSession` (ROPC) sessions stay unrevalidatable** — that entry point takes no refresh
  token, so the floor finds nothing to ask with and fails open for the cookie's whole life.
- ⚠️ **A fail-open backs the anchor off by 30s** rather than retrying on the next request. Without
  it, "retry next request" means "retry on EVERY request" against an IdP that is already unwell,
  with a failing network call added to every page load.
- ⚠️ **The refresh-token carry-forward guard in `maybeRevalidate` is currently unreachable and a
  mutation deleting it SURVIVES the suite** — verified, not assumed. `x/oauth2` already carries the
  previous refresh token forward when a refresh response omits one, so no test driving a real
  `TokenSource` can tell the two versions apart. It is kept deliberately; do not "simplify" it on
  the evidence that nothing goes red, because nothing can.

### Verification

Full suite green under `-race`. Six mutations applied and compile-verified; five caught:
fail-closed-on-any-`RetrieveError` (4 tests) · the lazy `TokenSource` refresh (11 tests) ·
zero-anchor-as-epoch (1) · revalidation dropped from `OptionalSession` (1) · `no-store` removed (1).
The sixth is the carry-forward guard recorded above.

## v0.18.0 — 2026-09-07

**Where a person lands when they log in.** Three defects, all of them invisible from the consumer's
side because the deciding line was inside this library. Pays **go-vai-oidc#3** and **obol#29**;
the landing decision needs **obol ≥ 3.185.0**, and everything else works against any obol.

Additive: a consumer that changes nothing behaves exactly as before, with one deliberate exception
noted at the end.

### 1 — a first-time human had two possible fates and neither was onboarding

`obolresolver` set `user.OrgID = memberships[0].org_id` — and obol serves that list ordered
`joined_at ASC`, so it is *the oldest membership*. For anyone who touched a sibling product first
that is an auto-minted personal workspace rather than the company they belong to. The only
alternative was `AllowEmptyMembership=false` rejecting the login to a logout page.

⛔ **THE ROOT CAUSE IS THAT A BRAND-NEW USER IS BYTE-INDISTINGUISHABLE FROM A RETURNING ONE.** obol
mints a `pending`, tierless personal organization for every authenticated subject with no
membership, so "no org" never arrives — and three consumer services each wrote a fail-closed
"no org ⇒ reject the login" path that is therefore **dead code**, while the human those paths were
written for sails into the product UI on an unfunded placeholder.

obol now serves a **decision** on the same response: `onboarding` · `org_selection` · `ready`, plus
an absolute URL it computes. `User.Landing` carries it; `Landing.RedirectTarget()` decides;
`handleCallback` acts on it. Nil means the backend expressed no opinion (an older obol, a custom
resolver, none at all) and the callback behaves exactly as before.

⚠️ **`OrgID` IS STILL FILLED IN EVERY ARM, INCLUDING `org_selection`, AND REMOVING THAT IS THE MOST
TEMPTING WRONG CHANGE.** obol fills it beside the decision on purpose: several services in that
fleet read an **empty org id as *all tenants***, so a consumer that ignores `landing` must degrade
to the previous behaviour and never to a cross-tenant read. It is also what lets the fleet adopt
this in any order.

⚠️ **The landing URL is NOT passed through `isValidRedirect`, and that split is the security
argument.** `isValidRedirect` enforces a same-origin *relative path* because the value it guards
comes from the **browser** (`/auth/login?redirect=…`). A landing URL is the opposite kind of value —
absolute and cross-origin by construction, from an authenticated server-to-server response — so
that helper would reject every correct one. It is admitted instead by `obolresolver`, the only
component that knows which backend it is talking to: an absolute `http`/`https` URL with a host and
no embedded credentials, optionally pinned by `AllowedLandingHosts`. A rejected URL does **not**
reject the login; the decision still reaches the consumer and the login finishes where it would
have.

⚠️ **`AllowedLandingHosts` must NOT default to `BaseURL`'s host, which is the obvious tightening and
is wrong.** `BaseURL` is how a service *dials* obol and is routinely cluster-internal; the landing
URL is the *public* address a browser must reach. A same-host rule would reject every correct URL
and the failure would look like obol not serving a decision at all.

### 2 — every successful login went to a hard-coded `/`

`target := "/"` with no config field. Two surveyed consumers were broken by it in two different
ways: one serves its UI under a prefix and registers nothing at `/`, so **every successful login
answered 404**; the other serves a public marketing site at `/`, so every signed-in administrator
landed on the **marketing homepage** — the more dangerous shape, because nothing looks broken and
nobody files a bug. Neither could fix it from its own side.

New `Config.PostLoginRedirect`, defaulting to `/` so the change is additive, validated at `New()`
rather than at the end of somebody's login.

### 3 — `RequireSession` discarded every deep link

A signed-out browser request to a gated page is turned into a login in exactly one place — this
middleware's refusal — and it redirected to a **static** `LoginPath`. So a shared admin URL, a
bookmarked report or a link in a ticket sent the person to the login screen and then to the service
root, and no consumer could repair it because the wanted path exists only inside this function. It
now carries `?redirect=<the request's own URI>`, which is same-origin by construction, and
`handleLogin` re-validates it as it always did.

⚠️ **`appendQueryParam` and not string concatenation.** Both surveyed consumers use
`/auth/login?kc_idp_hint=google`, so a naive join produces a second `?` and **loses the IdP hint** —
downgrading a Google-federated login to Keycloak's own password form.

### Also

- **A version header on the `obolresolver` request** (`X-Obol-Client-Version: go-vai-oidc/0.18.0`).
  ⚠️ **This is the only place a named measurement gap could be closed.** obol counts which client
  contract each consumer runs, and that rail had an irreducible `absent` floor *because this module
  hand-builds its request and carried no version header on any released version* — so a share of it
  belonged to a shared dependency no consumer could fix by pinning a newer obol SDK. Measured on the
  dev cluster beforehand: one service read `identity.write` 1,329 against `absent` 1,672.
  `TestClientVersionMatchesTheManifest` keeps the string in step with `versions.yaml`, because a
  version that drifts is worse than none — obol bounds it against the contract it ships, so a stale
  value reads as a *different, older consumer* rather than as unknown.
- **A cross-origin return-to** (`?consumer_return_to=`) on the landing URL, built from
  `CallbackURL` rather than from the request, because a request-derived scheme is wrong behind a
  TLS-terminating proxy. ⚠️ It is deliberately **not** named `return_to`: that is a same-origin
  convention in these products (obol's own login screen refuses a non-relative value on it), and
  handing it a cross-origin absolute URL would be silently dropped at best and an open redirect the
  first time somebody widened the reader. **Nothing honours it yet** — it is recorded here because
  this is the only moment a consumer knows both its own origin and where the person was heading.
- **`TestSessionCarriesEveryUserFieldOrLedgersWhyNot`**, a guard for a defect this repository has
  already shipped: v0.14.0 added `User.Memberships` and a hand-rolled `sessionPayload` literal
  silently dropped it, leaving multi-org consumers with no picker. The fix at the time was a
  **comment** warning the next person, and a comment cannot fail a build. `Landing` is its first
  ledgered omission — deliberately not persisted, because a verdict about one login goes stale the
  moment the person acts on it.

### The one behaviour change

`RequireSession`'s browser refusal now redirects to `LoginPath` **with** `?redirect=…` instead of
bare. A consumer that pattern-matches that Location exactly will see the difference; nothing else
does.

## v0.17.0 — 2026-08-21

**A session user carries the teams it belongs to.** Fully additive and backward-compatible:
a resolver that supplies no teams leaves every new field nil and existing consumers are
unaffected. Pays **atlas#248**; needs **obol ≥ 3.114.0**, which emits the field.

### The gap this closes, and why it was not what the record said

⛔ **THREE SHIPPED FEATURES GOVERN NOTHING BECAUSE A DELEGATED IDENTITY ARRIVES WITH NO TEAMS** —
trove's coffer team narrowing, mediagen's EU-residency team tier, and conduit's ReBaC-via-teams
all read the forwarded identity's team ids, and nothing upstream of them had any to give.

⚠ **THE RECORDED BLOCKER WAS STALE.** It read as "the source of truth holds no teams, so adding a
field ships an always-empty one". Measured: obol has a real team subsystem — rows, an active-only
query, and a per-user read (obol#15, **closed**) — and the identity channel used for API-key/S2S
resolution has been returning populated team ids all along. What had never been extended was the
one endpoint the browser-session path actually calls, `/identity/ensure`.

⚠ **AND charonmw ALREADY CARRIES THE FIELD END TO END** — `Identity.TeamIDs`, the `ctx`/`dlg` S2S
claims, the signer, and the receiver-side extraction. Nothing needed adding to the wire; it has
had the field and nothing to put in it.

### Added

- **`Membership.TeamIDs`** — the user's active teams within **that** org. ⚠ Teams are per-org and
  the field sits on the membership for that reason: a multi-org user has a different team set in
  each org.
- **`User.TeamIDsForOrg(orgID)`** — the pairing, derived once. ⚠ Its callers build a delegated
  identity for a downstream service, so a team id paired with the wrong org is **a grant in an org
  the user did not act in**, not a cosmetic mix-up. Revert-checked against the realistic wrong
  implementation (return the first membership's teams): that mutation hands org-beta org-alpha's
  teams and the guard catches it.
- **`obolresolver`** decodes obol's per-membership `team_ids` and maps it through.

### Compatibility

⚠ **nil IS NOT "this user is in no team".** An older obol emits no key at all and decodes to the
same nil as a genuinely teamless user; a caller that must tell those apart has to ask the
directory, not the session. Obol emits the field unconditionally from the release that adds it, so
the ambiguity is bounded to the version skew. A control test pins that a payload with no `team_ids`
still resolves.

⚠ **Sessions minted before this release carry no teams until the user logs in again** — the
resolver runs at session establishment, not per request.

### Fixed

- `versions.yaml` said **0.15.1** on the commit tagged **v0.16.0**. Metadata-only (nothing in Go
  reads it here), but it is the file the house rules call the single source of version truth.

## v0.16.0 — 2026-07-21

**Generic OIDC issuer support + first public Apache-2.0 release.** Fully additive and
backward-compatible: existing Keycloak consumers are unaffected (a config setting `KeycloakURL` +
`Realm` behaves exactly as before).

### Added

- **`Config.IssuerURL`** — point the Relying Party at *any* spec-compliant OIDC issuer (Google,
  Okta, Auth0, Entra, Authentik, Dex, …). Discovery goes directly to the issuer
  (`<IssuerURL>/.well-known/openid-configuration`). When set, `KeycloakURL`/`Realm` are ignored.
- **`Config.discoveryURL()`** semantics: exactly one discovery source is required — `IssuerURL`, or
  the Keycloak convenience path (`KeycloakURL` + `Realm`). `validate()` now requires the Keycloak
  fields only when `IssuerURL` is empty; the client/session fields are always required.
- Tests: generic-issuer discovery (non-`/realms/` issuer), config-validation matrix for the two
  discovery sources, and an explicit non-Keycloak (`realm_access`-absent) realm-roles case.

### Changed

- Public release hygiene: added `LICENSE` (Apache-2.0), `SECURITY.md`, `CONTRIBUTING.md`, and CI
  (`go test -race` + `golangci-lint` + `govulncheck`). README rewritten generic-first. `go.mod`
  pinned to `go 1.25` (dependency floor: `coreos/go-oidc/v3` and `golang.org/x/oauth2` require 1.25).

## Earlier releases (pre-public)

`v0.16.0` is the first public release. The library was developed privately
through `v0.15.x`; the condensed history below preserves the API-relevant
changes with internal project references removed. All entries are dated
2026-04-14 → 2026-07-05, and every release listed is backward-compatible with
the one before it unless noted.

- **v0.15.1** — `Auth.IssueSession` now persists `Memberships` and `RealmRoles`
  (the inline-login/ROPC session-write path had dropped them via a hand-rolled
  payload literal; it now shares `sessionPayload.fromUser` with the callback
  path). Additive on the wire (`omitempty`); existing sessions unaffected.
- **v0.15.0** — first-class Keycloak realm roles: `User.RealmRoles []string` +
  `User.HasRealmRole(role)`, extracted from the standard `realm_access.roles`
  claim and persisted in the session. Additive.
- **v0.14.1** — regression fix: `handleCallback` now writes the full membership
  set into the session (v0.14.0 resolved it but dropped it before the cookie
  write). Consumers on v0.14.0 should upgrade.
- **v0.14.0** — `User.Memberships []Membership` surfaces the complete org set so
  consumers can render a multi-org picker; committed via
  `Auth.UpdateSession`. Fully backward compatible (the first membership stays the
  default active org).
- **v0.13.0** — transparent session-cookie chunking: when `RetainTokens` makes
  the encrypted session exceed the browser's ~4 KB single-cookie limit, it is
  split across `<name>_1..N` and reassembled on read (fail-closed: a missing/torn
  chunk → clean `ErrSessionInvalid`, never a partial decrypt). The single-cookie
  fast path is byte-identical to v0.12.
- **v0.12.0** — optional access-token retention + transparent refresh:
  `Config.RetainTokens` (default `false`) stores access/refresh tokens in the
  session; `Auth.AccessToken(w, r)` returns a valid token, refreshing and
  re-persisting when expired. Default behaviour unchanged when off.
- **v0.11.0** — `Auth.VerifyIDToken(ctx, rawIDToken) (*User, error)`: a public
  JWKS-backed verifier so consumers using an alternate grant (ROPC, token
  exchange) verify tokens with the same trust guarantee as the callback path
  (signature, `iss`, `aud`, `exp`). Strictly additive.
- **v0.10.0** — `Auth.IssueSession(w, r, *User, rawIDToken)`: write a
  `vai_session` cookie WITHOUT the redirect flow (for backend-proxied ROPC and
  branded inline-login surfaces). Produces a cookie byte-identical to the
  standard flow. The library does not perform the credential exchange — that
  remains the consumer's responsibility.
- **v0.9.0** — `NewBackground(ctx, cfg) *DeferredAuth`: a non-blocking
  constructor that runs discovery on a background goroutine and exposes
  `Ready()`/`Get()`/`Err()`, so a Kubernetes pod can serve `/health` immediately
  and gate `/ready` (503 until discovery succeeds) instead of failing
  connection-refused. Pure-additive; `New` semantics unchanged.
- **v0.8.0** — `Config.DiscoveryRetryBudget`: a jittered exponential-backoff
  retry around discovery, closing the cold-boot "provider not yet reachable"
  race. Set to a negative value to preserve the pre-v0.8.0 single-shot semantics.
- **v0.7.0** — `Config.RequireEmailDomain`: an email-domain claim gate applied in
  the callback (before `UserResolver`), with typed sentinels
  `ErrEmailDomainMismatch` + `ErrEmailClaimMissing`. NOTE: this gate matches the
  email *domain* only — it does not assert `email_verified` (see SECURITY.md).
- **v0.6.0** — the optional `obolresolver` sub-package: a reference `UserResolver`
  adapter that delegates org resolution to an external identity service via
  `POST /api/v1/identity/ensure`. Purely additive; adds no dependency to the root
  package.
- **v0.5.0** — `kc_idp_hint` + `prompt` query-param passthrough from
  `/auth/login` to the Keycloak authorize URL (whitelisted to those two params),
  so a consumer SPA can drive IdP selection directly.
- **v0.4.0** — `Config.IssuerURLOverride`: discover at one URL but accept a
  different canonical `iss` — the split-horizon case where cluster-internal
  callers reach the provider by a different network path than the browser-visible
  issuer.
- **v0.3.0** — module-path fix release; API byte-identical to v0.2.2.
- **v0.2.2** — nil-safety fixes (`UpdateSession` mutate callback, callback
  `UserResolver` nil return).
- **v0.2.1** — documentation and test alignment.
- **v0.2.0** — identity resolution + multi-org: `User.OrgID`, `User.Claims`,
  `Config.ExtraClaims`, `Config.UserResolver`, `Auth.UpdateSession()`.
- **v0.1.0** — initial release: OIDC Authorization Code Flow with PKCE,
  AES-256-GCM encrypted stateless session cookies, `RequireSession` /
  `OptionalSession` chi middleware, federated logout, open-redirect-protected
  `?redirect=`, browser-vs-API detection, and `errors.Is` sentinels.
