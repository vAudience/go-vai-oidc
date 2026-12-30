package vaioidc

import (
	"context"
	"encoding/base64"
	"fmt"
	"log/slog"
	"strings"
	"time"
)

// Config holds the configuration for OIDC authentication.
// Required fields must be set; optional fields have sensible defaults applied by New().
type Config struct {
	// Generic OIDC issuer (any spec-compliant provider).
	//
	// When set, discovery is performed directly against this issuer URL
	// (go-oidc appends "/.well-known/openid-configuration"), and
	// KeycloakURL/Realm are ignored. Use this for Google, Okta, Auth0,
	// Entra, Authentik, Dex, or any spec-compliant OIDC provider — e.g.
	// "https://accounts.google.com" or "https://auth.example.com/realms/acme".
	//
	// Leave empty to use the Keycloak convenience path (KeycloakURL +
	// Realm), which composes the issuer as "<KeycloakURL>/realms/<Realm>".
	// Exactly one of {IssuerURL} or {KeycloakURL + Realm} must be set.
	//
	// IssuerURL must equal the provider's own `iss` value exactly:
	// go-oidc verifies that the discovery document's `issuer` matches
	// the URL discovery was fetched from (byte-for-byte, trailing slash
	// aside — which this library trims). Providers whose `iss` differs
	// from their discovery base (e.g. a tenant-templated issuer, or a
	// split-horizon deployment) must set IssuerURLOverride to the
	// canonical `iss`.
	//
	// Distinct from IssuerURLOverride: IssuerURL is WHERE discovery
	// fetches from; IssuerURLOverride only changes WHICH issuer-claim
	// value is accepted (the split-horizon / iss-mismatch case).
	IssuerURL string

	// Required (Keycloak convenience path — omit when IssuerURL is set).
	KeycloakURL  string // Base URL, e.g. "https://keycloak.example.com"
	Realm        string // Realm name, e.g. "acme"
	ClientID     string // OIDC client ID registered with the provider
	ClientSecret string // OIDC client secret

	// Required: Service endpoints.
	CallbackURL string // Full callback URL, e.g. "https://myapp.example.com/auth/callback"

	// Required: Session encryption.
	SessionSecret string // base64-encoded 32-byte AES-256 key (openssl rand -base64 32)

	// Optional: Logout & login redirect.
	LogoutRedirect string // Where to redirect after logout (default: "/")
	LoginPath      string // Full login path for RequireSession redirects (default: "/auth/login")

	// PostLoginRedirect is where a successful login lands when the browser was
	// not deep-linking anywhere (default: "/").
	//
	// ⚠️ SET IT WHENEVER THIS SERVICE'S UI IS NOT AT THE ROOT. Until v0.18.0 this
	// was a hard-coded "/" with no way to override it, and it was wrong for two
	// surveyed consumers in two different ways — one served its UI under a prefix
	// and registered nothing at "/", so **every successful login answered 404**;
	// the other serves a public marketing site at "/", so every signed-in
	// administrator landed on the marketing homepage with no error anywhere. The
	// second is the more dangerous shape, because nothing looks broken.
	//
	// It must be a safe relative path (the same rule `?redirect=` obeys). An
	// invalid value is refused at New() rather than at the end of somebody's
	// login.
	//
	// ⚠️ IT IS NOT A FALLBACK FOR A REFUSED LOGIN — that is LogoutRedirect. This
	// is the destination for a login that SUCCEEDED and had nowhere in
	// particular to go.
	PostLoginRedirect string

	// LandingReturnPath, when set, chooses the path the identity backend is
	// asked to send the browser back to after its landing flow (onboarding,
	// org selection, …), instead of the login's own post-login target (v0.34.0).
	// It receives that target — the deep link, else PostLoginRedirect — and
	// returns a relative path on this service; the library makes it absolute
	// from CallbackURL and carries it as `consumer_return_to`, as before.
	//
	// ⚠️ WHY IT EXISTS: the callback seats the session in whatever organisation
	// the backend answered BEFORE the person chose one, and the chooser then
	// returns straight to the target, so the pick never reaches the session. A
	// consumer with a door that re-asks the backend (aigentverse's
	// /auth/reseat?return_to=…) routes the return through it. And without a deep
	// link the target is "/", which carries no return at all: the person is left
	// on the identity backend's own dashboard. The hook is called for "/" too.
	//
	// ⚠️ A RESULT THAT IS NOT A SAFE RELATIVE PATH (isValidRedirect's rule) IS
	// IGNORED and the login's own target is carried instead, because the value
	// is handed to another origin. nil keeps the pre-v0.34.0 behaviour exactly.
	LandingReturnPath func(target string) string

	// Optional: Session.
	SessionTTL     time.Duration // Session cookie lifetime (default: 24h)
	CookieName     string        // Session cookie name (default: "vai_session")
	CookiePath     string        // Session cookie path (default: "/")
	InsecureCookie bool          // Set true to allow cookies over plain HTTP (default: false = HTTPS-only)

	// Optional: flow-cookie name prefix (default "" = the existing names exactly).
	//
	// FlowCookiePrefix is prepended to the name of EVERY flow cookie this
	// broker writes, reads, clears or counts: the per-flow state cookie, the
	// PKCE verifier, the max_age marker, the session-sync marker and the
	// kc_action marker (and the fixed pre-v0.37.0 fallback names of the same).
	// It is applied before the `__Host-` prefix of CookieHostPrefix, so the
	// result is `__Host-<FlowCookiePrefix>vai_oidc_state_<flow>`. The session
	// cookie is NOT affected: it is named by CookieName.
	//
	// ⛔ SET IT WHEN TWO BROKERS SHARE AN ORIGIN. Cookies are scoped by host and
	// path, not by broker: a broker mounted at Path=/definitions and another at
	// Path=/ both have their flow cookies sent to /definitions/*, under the same
	// names. Reads then depend on cookie order, duplicate refusal rejects the
	// callback, and makeRoomForFlow of one broker counts (and evicts) the other's
	// flows. A distinct prefix per broker makes the two name spaces disjoint
	// (e.g. "defs_" gives defs_vai_oidc_state_<12 hex>).
	//
	// Rules: an RFC 6265 cookie-name token (letters, digits and !#$%&'*+-.^_`|~;
	// no space, no separator, no control character), at most 32 bytes. New()
	// refuses anything else with ErrInvalidConfig, so the prefix can never
	// produce an invalid cookie name.
	//
	// ⚠️ `__Host-` and `__Secure-` (matched case-insensitively, as browsers do)
	// are meaningful at the START of a prefix: a prefix beginning `__Host-` is
	// refused unless InsecureCookie is false and CookiePath is "/", and
	// `__Secure-` unless InsecureCookie is false — the browser would otherwise
	// drop every flow cookie silently. A broker on a non-root CookiePath cannot
	// use `__Host-` at all (use CookieHostPrefix only at Path=/); give it a plain
	// FlowCookiePrefix instead. With CookieHostPrefix a FlowCookiePrefix that
	// already begins `__Host-` is not prefixed twice.
	//
	// ⚠️ Setting or changing it renames the flow cookies: a login in flight across
	// the deploy ends at LogoutRedirect (five minutes, oidcCookieMaxAge).
	FlowCookiePrefix string

	// Optional: `__Host-` cookie prefix (v0.32.0, default false = the
	// pre-v0.32.0 cookie names exactly).
	//
	// When true, EVERY cookie this package sets carries the `__Host-` prefix:
	// the session cookie (and its chunks) and the flow cookies (state, PKCE
	// verifier, the session-sync marker and the step-up max_age and kc_action markers). A
	// browser accepts a `__Host-` cookie only when it is Secure, has Path=/
	// and carries NO Domain attribute — so a sibling host on the same site
	// (another subdomain of a parent domain that is not on the Public Suffix
	// List) can no longer plant ("toss") a cookie this package will read.
	// Without it, a hostile sibling can set its own state + verifier on the
	// parent domain and navigate the victim to the callback with its own
	// code: a login CSRF that signs the victim into the attacker's account.
	//
	// ⛔ New() REFUSES the combination with InsecureCookie or a CookiePath
	// other than "/": the browser would silently drop every cookie and every
	// login would end at LogoutRedirect. This package never sets a cookie
	// Domain, so that requirement is always met.
	//
	// ⚠️ Turning it on RENAMES the session cookie (CookieName gains the
	// prefix unless it already has it), so every existing session is signed
	// out once, and a login in flight across the deploy ends at
	// LogoutRedirect. Not usable for the path-prefix portal pattern
	// (CookiePath "/<product>"), which cannot satisfy Path=/.
	CookieHostPrefix bool

	// Optional: refuse callbacks that the browser marks as navigated from the
	// same site (v0.32.0, default false = pre-v0.32.0).
	//
	// When true, /callback answers a request whose `Sec-Fetch-Site` header is
	// `same-site` or `same-origin` the way it answers a missing state cookie
	// (redirect to LogoutRedirect; a session-sync callback reports `error`).
	// A genuine callback is a redirect from the IdP, which a browser reports
	// as `cross-site`; a navigation started by a sibling host is `same-site`.
	// A request without the header (an older browser) is let through.
	//
	// ⛔ DO NOT ENABLE IT WHEN THE IdP IS SAME-SITE WITH THE CALLBACK (e.g.
	// keycloak.example.com and app.example.com): every legitimate callback is
	// then `same-site` and every login fails. It is defence in depth only — an
	// attacker can launder the navigation through any cross-site redirector —
	// the control against cookie tossing is CookieHostPrefix.
	RejectSameSiteCallback bool

	// Optional: OIDC.
	Scopes []string // OIDC scopes (default: [openid, profile, email])

	// Optional: Claims & identity resolution.
	ExtraClaims  []string     // Extra ID token claim names to extract into User.Claims
	UserResolver UserResolver // Called during OIDC callback to enrich user (resolve org, etc.)

	// Optional: Token retention (v0.12.0).
	//
	// When true, the OIDC callback also stores the user's Keycloak
	// access_token + refresh_token + access-token expiry in the encrypted
	// session, enabling Auth.AccessToken(w, r) to return a currently-valid
	// access token (refreshing transparently via the refresh token) that the
	// service can forward as `Authorization: Bearer` to a downstream API that
	// validates Keycloak access tokens directly (e.g. charon /api/v1/keys for
	// self-service API-key minting).
	//
	// Default false — the pre-v0.12.0 behaviour, where only the id_token is
	// retained (for logout) and the access/refresh tokens are discarded.
	//
	// TRADE-OFF: retaining both tokens adds ~2–4 KB (encrypted+base64) to the
	// session cookie on top of the id_token. Combined with a large id_token
	// this can approach the ~4 KB per-cookie browser limit; a session above
	// CookieSizeWarnThreshold is split across chunked cookies (logged at DEBUG,
	// at WARN once it nears the chunk cap).
	// For long-lived refresh that survives Keycloak SSO logout, add
	// "offline_access" to Scopes; otherwise the refresh token is valid only
	// while the Keycloak SSO session lives.
	RetainTokens bool

	// Optional: Session revalidation floor (v0.19.0).
	//
	// ZERO = OFF, which is the pre-v0.19.0 behaviour exactly: the session cookie
	// is decrypted, its Exp is checked, and the IdP is never re-contacted.
	//
	// When positive, a request whose session has gone longer than this without
	// being validated performs a `refresh_token` grant against the IdP before
	// being served. Three things follow, and only the first is the headline:
	//
	//  1. ⭐ SIGN-OUT PROPAGATES. Keycloak invalidates refresh tokens bound to an
	//     SSO session when that session ends, so a refusal carrying
	//     `invalid_grant` IS the signal that the person signed out of a sibling
	//     product. Without this, signing out of one product leaves every other
	//     product serving that person with full access until its own cookie
	//     expires — up to SessionTTL — with every health signal green.
	//  2. ⭐ THE SESSION BECOMES SLIDING. Today the cookie's Exp is ABSOLUTE: it
	//     is set once at login and never moves. A successful revalidation
	//     re-stamps it, so an active client stays signed in and an abandoned one
	//     does not.
	//  3. ⭐ IT KEEPS THE IdP SESSION ALIVE TOO. A successful refresh grant is a
	//     Keycloak interaction, so it resets `ssoSessionIdleTimeout`. That is
	//     what stops the product cookie and the SSO session expiring on
	//     independent, inverted clocks.
	//
	// The absolute ceiling is NOT a value here: it is the realm's
	// `ssoSessionMaxLifespan`. A refresh grant fails once the SSO session passes
	// it regardless of what this library does, so the ceiling belongs to the
	// realm and is enforced by the same `invalid_grant` path.
	//
	// ⛔ REQUIRES RetainTokens. Revalidation needs the refresh token, which only
	// RetainTokens stores. New() REFUSES the combination rather than accepting
	// it, because a revalidation interval that silently does nothing is
	// indistinguishable — in config, on the wire, and in the pod spec — from one
	// that works.
	//
	// ⛔ MUST BE SHORTER THAN SessionTTL, and New() refuses otherwise: a floor
	// the cookie never survives to reach is inert, and looks configured.
	//
	// ⚠️ CHOOSE IT AGAINST THE REALM'S ACCESS-TOKEN LIFETIME. It is the window in
	// which a sign-out elsewhere may go unnoticed. Matching the access-token
	// lifetime (300s on this fleet's realm) means the refresh is doing work that
	// was needed anyway.
	//
	// ⚠️ CONCURRENCY, ON A REALM THAT ROTATES REFRESH TOKENS. Several requests
	// arriving together after the floor elapses each perform their own grant.
	// With `revokeRefreshToken = false` (this fleet's realm) that is harmless,
	// because the token is not single-use. With rotation ON, the losers of the
	// race hold a token the winner has invalidated and will fail their NEXT
	// revalidation with `invalid_grant` — i.e. a spurious sign-out. Do not
	// enable this against a rotating realm without addressing that first.
	// The same hazard already exists in Auth.AccessToken(); this field makes it
	// reachable on ordinary page loads rather than only on API-key minting.
	RevalidateInterval time.Duration

	// ReresolveOnRevalidate re-runs the login gates and the UserResolver each
	// time a revalidation grant SUCCEEDS (v0.25.0). Default false, which is
	// v0.24.0 behaviour exactly: the resolver runs at the login callback only.
	//
	// ⭐ WITHOUT IT, WHAT THE RESOLVER SAID AT LOGIN IS FROZEN FOR THE WHOLE SSO
	// SESSION. RevalidateInterval keeps the session alive only while the IdP
	// session lives, and a sliding session can outlive any number of changes in
	// the identity backend: a person demoted or removed from an organization
	// keeps the login-time OrgID, Memberships and role until they log in again.
	//
	// When true, after a successful refresh grant the identity is rebuilt from
	// the refreshed ID token when the IdP returned one (verified exactly as the
	// callback verifies it), else from the identity stored in the session, and
	// passed through the SAME function the callback uses (RequireEmailVerified,
	// RequireEmailDomain, then UserResolver). The answer is applied as follows:
	//
	//   - A User → it REPLACES the session's user-visible fields (OrgID,
	//     Memberships, Claims, RealmRoles, …) exactly as the callback stores a
	//     login's answer, and the cookie is re-stamped as revalidation already
	//     does. ONE exception: an active OrgID chosen after login (via
	//     UpdateSession) is kept while it is still among the new Memberships,
	//     so a multi-org picker's choice is not reset every interval. Any
	//     other field a consumer wrote with UpdateSession is replaced.
	//   - A User with no OrgID and no Memberships → applied as-is (an org-less
	//     session), which is what the callback stores for the same answer. ⛔
	//     EXCEPT when its Landing redirects (onboarding, closed_beta, …): at
	//     login that answer sends the browser to the backend's funnel, and a
	//     revalidation cannot navigate, so the session is ENDED instead and the
	//     next login lands the person in the funnel. Keeping an org-less session
	//     would serve requests the login never would.
	//   - (nil, nil), or a login gate refusing → the callback would refuse this
	//     login, so the session is ENDED: cookies cleared, the request treated
	//     as signed out (the same answer as an invalid_grant).
	//   - An ERROR → FAIL OPEN, matching revalidation's own posture: the previous
	//     OrgID/Memberships/claims are kept, a WARN is logged, the refreshed
	//     tokens are persisted, Exp does NOT slide, and the next attempt is
	//     backed off exactly as an IdP outage is. A session therefore never
	//     gains life while its resolved fields cannot be re-derived: a resolver
	//     outage longer than SessionTTL ends it on its own Exp.
	//
	// The landing decision itself is not persisted and is never acted on here.
	//
	// ⚠️ IT PUTS A RESOLVER CALL ON THE REVALIDATION PATH, i.e. at most once per
	// RevalidateInterval per session, on an ordinary request. Size the interval
	// against the identity backend, not only against the IdP.
	//
	// ⛔ REQUIRES RevalidateInterval AND UserResolver. New() refuses either
	// missing, because without the first it never runs and without the second
	// there is nothing to re-resolve — both would be inert and look configured.
	ReresolveOnRevalidate bool

	// SessionOrg (v0.44.0) turns on "one sign-in, one organisation": the
	// organisation of a session is the identity backend's answer for the
	// sign-in, re-checked as requests need it, and a write from a page built
	// for another organisation is refused with 409 ORG_CHANGED. Off by default.
	// See SessionOrgConfig and sessionorg.go.
	SessionOrg SessionOrgConfig

	// SessionSyncEnabled turns on the silent identity-reconciliation endpoint at
	// <mount>/session/sync (v0.20.0). Default false, which is pre-v0.20.0
	// behaviour exactly: the route exists and answers `disabled`, and no browser
	// that does not embed the sync iframe ever reaches it.
	//
	// ⭐ IT ANSWERS A QUESTION RevalidateInterval STRUCTURALLY CANNOT, AND THE TWO
	// ARE COMPLEMENTARY, NOT ALTERNATIVES. The revalidation floor is a
	// SERVER-side check that asks "is the session this cookie was minted from
	// still alive?" — it covers closed tabs and API traffic, and it is the only
	// half that works without a browser. Session sync is a BROWSER-side check
	// that asks "who is signed in HERE, right now?" — it is the only half that
	// can see a person signing in as somebody else, because a refresh grant is
	// bound to the old session and Keycloak keeps that session alive when a new
	// one is created. Enable both.
	//
	// ⛔ IT REQUIRES NOTHING OF THE REALM. The silent request reuses this
	// consumer's already-registered CallbackURL, so no `redirectUris` entry, no
	// client change and no converger run is needed on any fleet.
	//
	// ⚠️ It does NOT require RetainTokens. A sync round trip mints its own tokens
	// and discards them; the comparison is made on ID-token claims.
	SessionSyncEnabled bool

	// Optional: Email domain gate.
	//
	// When set, the OIDC callback rejects logins whose `email` claim's
	// domain does not match this value. Since v0.43.0 the claim is read
	// with the staff predicate's strict parse: one bare RFC 5322
	// addr-spec, parsed back to exactly the claim, so a second `@`, a
	// display-name form, a quoted local part, a comment and a trailing
	// dot are refused (`email_claim_missing_or_malformed`). The domain
	// comparison is exact and case-insensitive; the configured value is
	// lowercased once at applyDefaults().
	//
	// Validated at New(): non-empty values must contain no `@` and no
	// whitespace. The realm-side flow is the primary IdP gate (e.g. a
	// `google-only` browser flow constraining the upstream IdP
	// to Google); this field is the in-app belt-and-braces check that
	// keeps a misconfigured realm from federating arbitrary identities
	// into the consumer service.
	//
	// For Google Workspace tenants, set this to your primary domain
	// (e.g. "example.com"). For non-Google IdPs the same `email`-claim
	// rule applies — go-vai-oidc does not consult Google's `hd` claim
	// because IdP-portability matters more than tightening the check
	// against one provider.
	//
	// ⛔ Since v0.43.0 a set domain gate also requires `email_verified: true`
	// (RequireEmailVerified is implied). AllowUnverifiedEmailDomain is the only,
	// named way back to a domain-only match.
	//
	// Empty (default) = no domain enforcement.
	RequireEmailDomain string

	// Optional: Verified-email gate (v0.24.0).
	//
	// When true, the callback refuses a login whose ID token does not carry
	// `email_verified: true` (redirect to LogoutRedirect, WARN log with reason
	// `email_not_verified`), BEFORE RequireEmailDomain and before UserResolver.
	//
	// ⛔ IMPLIED BY RequireEmailDomain SINCE v0.43.0. The domain gate reads the
	// `email` claim only; on a realm brokering a multi-tenant IdP a tenant admin
	// can put any address there ("nOAuth"), so a domain match on an unverified
	// address is not an identity check. applyDefaults() therefore sets this to
	// true whenever RequireEmailDomain is set, unless AllowUnverifiedEmailDomain
	// opts out by name.
	//
	// Default: false when RequireEmailDomain is empty; true when it is set.
	RequireEmailVerified bool

	// Optional: opt out of the verified-email default of the domain gate
	// (v0.43.0).
	//
	// When true, RequireEmailDomain matches the `email` claim's domain WITHOUT
	// requiring `email_verified: true` (the pre-v0.43.0 behaviour). Use it only
	// for a realm whose every identity provider verifies addresses itself and
	// does not map the claim. New() logs a WARN on every boot while it is set.
	//
	// It is refused at New() (ErrInvalidConfig) when RequireEmailDomain is
	// empty (it would opt out of nothing) or when RequireEmailVerified is also
	// true (the two contradict each other).
	//
	// Default: false.
	AllowUnverifiedEmailDomain bool

	// Optional: Observability.
	Logger *slog.Logger // Structured logger (default: slog.Default())

	// Optional: Discovery retry budget.
	//
	// Jittered discovery retry (v0.8.0). When non-zero, `New()` wraps the
	// initial OIDC discovery call in a jittered exponential-backoff
	// loop bounded by this wall-clock budget. Permanent-class errors
	// (4xx other than 408/429, malformed JSON) short-circuit
	// immediately; transient-class errors (5xx, 408, 429, raw
	// network, timeouts) retry until success or budget exhaustion.
	//
	// Default: 90 seconds (DiscoveryRetryBudgetDefault). Set
	// explicitly to 0 to disable retries entirely and preserve the
	// pre-v0.8.0 single-shot semantics.
	//
	// Rationale: closes the cold-cluster-boot failure class where a
	// consumer pod starts before keycloak finishes its own bootstrap,
	// the single discovery call gets "connection refused", and the
	// consumer locks in an `app.OIDCAuth = nil` state forever (until
	// a manual pod restart). 90s is generous enough to absorb
	// keycloak boot times on a fresh cluster and matches the same
	// retry budget shape used elsewhere for fail-open dependencies.
	DiscoveryRetryBudget time.Duration

	// Optional: Issuer URL override.
	//
	// When set, vai-oidc DISCOVERS at the URL composed from KeycloakURL+
	// Realm, but ACCEPTS the value of IssuerURLOverride as the issuer in
	// the discovery response (and uses it to verify ID-token `iss`
	// claims). This enables the kubernetes-native pattern where:
	//
	//   • the consumer pod calls discovery via the cluster-internal
	//     Keycloak Service URL (e.g.
	//     http://keycloak.<ns>.svc.cluster.local:8080),
	//
	//   • Keycloak (configured with `--hostname=keycloak.<public_base>`)
	//     returns the PUBLIC URL as the issuer field —
	//
	//   • without this override, the strict issuer-URL check inside
	//     go-oidc rejects the mismatch and discovery fails.
	//
	// Set to the SAME URL Keycloak returns as the issuer (i.e. the
	// public-base URL). Empty = use the strict default (discovery URL
	// must equal the issuer field).
	//
	// Internally implemented via go-oidc's `InsecureIssuerURLContext`
	// which is correctly named for the case where the API is exposed
	// publicly and the consumer chooses to bypass the check; in our
	// kubernetes-native deployment topology the override is a
	// LEGITIMATE configuration, not a security relaxation, because
	// the cluster-internal URL is just a different network path to
	// the same identity provider that issues the same tokens with
	// the same signing keys.
	IssuerURLOverride string
}

// UserResolver is called after ID token verification during the OIDC callback.
// It receives the user extracted from the token and must return the final user
// (with OrgID set, etc.) or an error to reject the login.
// If nil, no resolution is performed and the user is stored as-is.
//
// With Config.ReresolveOnRevalidate (v0.25.0) it is also called after every
// successful revalidation grant, with an input of the same shape (ID-token
// identity, no OrgID or Memberships); see that field for how each answer is
// applied. A resolver that must tell the two calls apart cannot, by design:
// both ask the same question.
type UserResolver func(ctx context.Context, user *User) (*User, error)

// secureCookie returns true if cookies should have the Secure flag.
func (c *Config) secureCookie() bool {
	return !c.InsecureCookie
}

// flowCookieName returns the name a flow cookie (state, PKCE verifier, sync
// marker, max_age and kc_action markers) is written and read under:
// FlowCookiePrefix (v0.41.0) + the base name, behind the `__Host-` prefix under
// CookieHostPrefix (v0.32.0). With neither set it is the base name unchanged.
func (c *Config) flowCookieName(base string) string {
	name := c.FlowCookiePrefix + base
	if c.CookieHostPrefix && !hasCookiePrefix(name, cookieHostPrefix) {
		return cookieHostPrefix + name
	}
	return name
}

// hasCookiePrefix reports whether name starts with a cookie-name prefix such as
// `__Host-`; browsers match these case-insensitively.
func hasCookiePrefix(name, prefix string) bool {
	return len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix)
}

// maxFlowCookiePrefixLen bounds FlowCookiePrefix: four concurrent flows carry
// five cookies each, and every name counts against the request-header budget.
const maxFlowCookiePrefixLen = 32

// cookieSecurePrefix is the RFC 6265bis `__Secure-` name prefix.
const cookieSecurePrefix = "__Secure-"

// isCookieNameToken reports whether s is a non-empty RFC 6265 cookie-name
// token (RFC 7230 tchar): ASCII letters, digits and !#$%&'*+-.^_`|~.
func isCookieNameToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", ch) >= 0:
		default:
			return false
		}
	}
	return true
}

// validateFlowCookiePrefix refuses a FlowCookiePrefix that would yield an
// invalid cookie name or one a browser silently drops. Empty is valid.
func (c *Config) validateFlowCookiePrefix() error {
	p := c.FlowCookiePrefix
	if p == "" {
		return nil
	}
	if len(p) > maxFlowCookiePrefixLen {
		return fmt.Errorf("FlowCookiePrefix is %d bytes, at most %d allowed: %w",
			len(p), maxFlowCookiePrefixLen, ErrInvalidConfig)
	}
	if !isCookieNameToken(p) {
		return fmt.Errorf("FlowCookiePrefix %q is not a valid cookie-name token (letters, digits and !#$%%&'*+-.^_`|~ only): %w",
			p, ErrInvalidConfig)
	}
	if hasCookiePrefix(p, cookieHostPrefix) && (c.InsecureCookie || c.CookiePath != defaultCookiePath) {
		return fmt.Errorf("FlowCookiePrefix %q starts with %s, which browsers accept only on a Secure, Path=/ cookie (InsecureCookie=%t, CookiePath=%q): use a plain prefix: %w",
			p, cookieHostPrefix, c.InsecureCookie, c.CookiePath, ErrInvalidConfig)
	}
	if hasCookiePrefix(p, cookieSecurePrefix) && c.InsecureCookie {
		return fmt.Errorf("FlowCookiePrefix %q starts with %s, which browsers accept only on a Secure cookie, but InsecureCookie is true: %w",
			p, cookieSecurePrefix, ErrInvalidConfig)
	}
	return nil
}

// discoveryURL returns the OIDC issuer/discovery URL: the explicit generic
// IssuerURL when set, otherwise the Keycloak convenience composition
// (KeycloakURL + "/realms/" + Realm). go-oidc appends
// "/.well-known/openid-configuration" to the returned value.
//
// A trailing slash on IssuerURL is trimmed: go-oidc compares the returned
// value against the discovery document's `issuer`, and most providers publish
// an `iss` with no trailing slash — leaving one on would both double the path
// separator on the discovery fetch and cause a spurious iss mismatch.
func (c *Config) discoveryURL() string {
	if c.IssuerURL != "" {
		return strings.TrimRight(c.IssuerURL, "/")
	}
	return fmt.Sprintf(keycloakIssuerTemplate, c.KeycloakURL, c.Realm)
}

// applyDefaults fills zero-value optional fields with sensible defaults.
func (c *Config) applyDefaults() {
	c.SessionOrg.applyDefaults()
	if c.PostLoginRedirect == "" {
		c.PostLoginRedirect = defaultPostLoginRedirect
	}
	if c.LogoutRedirect == "" {
		c.LogoutRedirect = defaultLogoutRedirect
	}
	if c.LoginPath == "" {
		c.LoginPath = defaultLoginPath
	}
	if c.SessionTTL == 0 {
		c.SessionTTL = defaultSessionTTL
	}
	if c.CookieName == "" {
		c.CookieName = defaultCookieName
	}
	if c.CookiePath == "" {
		c.CookiePath = defaultCookiePath
	}
	// v0.32.0: the session cookie joins the flow cookies under the prefix.
	if c.CookieHostPrefix && !strings.HasPrefix(c.CookieName, cookieHostPrefix) {
		c.CookieName = cookieHostPrefix + c.CookieName
	}
	if len(c.Scopes) == 0 {
		c.Scopes = []string{scopeOpenID, scopeProfile, scopeEmail}
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	// Discovery retry: zero-value opts in to the default 90s budget.
	// Set explicitly to a negative value to disable retries entirely
	// (we treat <=0 as disabled at the call site).
	if c.DiscoveryRetryBudget == 0 {
		c.DiscoveryRetryBudget = DiscoveryRetryBudgetDefault
	}
	// Lowercase the email-domain rule once so runtime comparisons are
	// plain equality. Empty stays empty.
	if c.RequireEmailDomain != "" {
		c.RequireEmailDomain = asciiLower(c.RequireEmailDomain)
	}
	// v0.43.0: a domain gate implies the verified-email gate. Only an explicit,
	// named opt-out keeps the domain-only behaviour. A contradictory config
	// (opt-out AND RequireEmailVerified) is left as written so validate()
	// refuses it.
	if c.RequireEmailDomain != "" && !c.AllowUnverifiedEmailDomain {
		c.RequireEmailVerified = true
	}
}

// validate checks that all required fields are set and the session secret is valid.
// Returns a descriptive error wrapping ErrInvalidConfig or ErrSessionKeyInvalid.
func (c *Config) validate() ([]byte, error) {
	// Required string fields. The discovery source is either the generic
	// IssuerURL or the Keycloak convenience path (KeycloakURL + Realm):
	// when IssuerURL is empty, both Keycloak parts are required. The
	// remaining fields are always required.
	type reqField struct{ value, name string }
	required := []reqField{
		{c.ClientID, "ClientID"},
		{c.ClientSecret, "ClientSecret"},
		{c.CallbackURL, "CallbackURL"},
		{c.SessionSecret, "SessionSecret"},
	}
	if c.IssuerURL == "" {
		required = append(required,
			reqField{c.KeycloakURL, "KeycloakURL (or set IssuerURL)"},
			reqField{c.Realm, "Realm (or set IssuerURL)"},
		)
	}
	for _, check := range required {
		if check.value == "" {
			return nil, fmt.Errorf("%s is required: %w", check.name, ErrInvalidConfig)
		}
	}

	// Decode and validate session key.
	key, err := base64.StdEncoding.DecodeString(c.SessionSecret)
	if err != nil {
		return nil, fmt.Errorf("SessionSecret is not valid base64: %w", ErrSessionKeyInvalid)
	}
	if len(key) != aesKeyLength {
		return nil, fmt.Errorf("SessionSecret decodes to %d bytes, need %d: %w", len(key), aesKeyLength, ErrSessionKeyInvalid)
	}

	// Validate RequireEmailDomain shape: a domain must not contain
	// `@` (would imply a full email was set in error) and must not
	// contain whitespace (would imply a config-rendering bug).
	if c.RequireEmailDomain != "" {
		if strings.ContainsAny(c.RequireEmailDomain, requireEmailDomainForbiddenRunes) {
			return nil, fmt.Errorf("RequireEmailDomain must not contain '@' or whitespace, got %q: %w",
				c.RequireEmailDomain, ErrInvalidConfig)
		}
	}

	// Validate the domain-gate opt-out (v0.43.0): it must name a gate that is
	// set, and it cannot be combined with the gate it opts out of.
	if c.AllowUnverifiedEmailDomain {
		if c.RequireEmailDomain == "" {
			return nil, fmt.Errorf("%s: %w", errMsgAllowUnverifiedWithoutDomain, ErrInvalidConfig)
		}
		if c.RequireEmailVerified {
			return nil, fmt.Errorf("%s: %w", errMsgAllowUnverifiedWithVerified, ErrInvalidConfig)
		}
	}

	// Validate PostLoginRedirect (v0.18.0). It is a value THIS SERVICE configures,
	// not one the browser supplies, so the check is not about open redirects — it
	// is about failing at boot rather than at the end of somebody's login. An
	// absolute URL here would send every successful login to another origin, and
	// a path that does not start with "/" would resolve relative to /auth/, which
	// is the shape that produces a 404 nobody can explain.
	//
	// ⚠️ applyDefaults() has already substituted "/" for an empty value, so this
	// only ever rejects a value somebody actually wrote.
	if !isValidRedirect(c.PostLoginRedirect) {
		return nil, fmt.Errorf("PostLoginRedirect must be a safe relative path beginning with '/', got %q: %w",
			c.PostLoginRedirect, ErrInvalidConfig)
	}

	// Validate the revalidation floor (v0.19.0). Both refusals exist because the
	// misconfiguration they catch is INVISIBLE at every other layer: the config
	// parses, New() succeeds, the pod boots, every login works, and the feature
	// that was configured simply never runs. There is no log line and no metric
	// that distinguishes "revalidating every 5 minutes" from "revalidating
	// never" — only the absence of a sign-out nobody was watching for.
	if c.RevalidateInterval > 0 {
		if !c.RetainTokens {
			return nil, fmt.Errorf(
				"RevalidateInterval is set to %s but RetainTokens is false: revalidation performs a refresh_token grant and only RetainTokens stores the refresh token, so the interval would be silently inert: %w",
				c.RevalidateInterval, ErrInvalidConfig)
		}
		if c.RevalidateInterval >= c.SessionTTL {
			return nil, fmt.Errorf(
				"RevalidateInterval (%s) must be shorter than SessionTTL (%s): a session that expires before its first revalidation is never revalidated at all: %w",
				c.RevalidateInterval, c.SessionTTL, ErrInvalidConfig)
		}
	}

	// Validate re-resolution (v0.25.0): refuse an inert switch, for the same
	// reason as the RevalidateInterval refusals above.
	if c.ReresolveOnRevalidate {
		if c.RevalidateInterval <= 0 {
			return nil, fmt.Errorf(
				"ReresolveOnRevalidate is set but RevalidateInterval is zero: re-resolution runs on a successful revalidation, so it would never run: %w",
				ErrInvalidConfig)
		}
		if c.UserResolver == nil {
			return nil, fmt.Errorf(
				"ReresolveOnRevalidate is set but UserResolver is nil: there is nothing to re-resolve: %w",
				ErrInvalidConfig)
		}
	}

	// Validate the `__Host-` prefix (v0.32.0). A browser silently DROPS a
	// `__Host-` cookie that is not Secure or not Path=/ — the config would
	// parse, New() would succeed, and every login would end at LogoutRedirect
	// with nothing in any log. Refuse it at boot instead.
	if c.CookieHostPrefix {
		if c.InsecureCookie {
			return nil, fmt.Errorf(
				"CookieHostPrefix requires Secure cookies but InsecureCookie is true: browsers refuse a %s cookie without Secure: %w",
				cookieHostPrefix, ErrInvalidConfig)
		}
		if c.CookiePath != defaultCookiePath {
			return nil, fmt.Errorf(
				"CookieHostPrefix requires CookiePath %q, got %q: browsers refuse a %s cookie with any other Path: %w",
				defaultCookiePath, c.CookiePath, cookieHostPrefix, ErrInvalidConfig)
		}
	} else if strings.HasPrefix(c.CookieName, cookieHostPrefix) && (c.InsecureCookie || c.CookiePath != defaultCookiePath) {
		// A hand-prefixed CookieName predates the option; warn rather than
		// refuse so an upgrade never becomes a boot failure.
		c.Logger.Warn(logMsgHostPrefixNameUnsatisfiable,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyCookieName, c.CookieName),
		)
	}

	// Validate FlowCookiePrefix (v0.41.0): a bad prefix would produce an invalid
	// or silently dropped cookie name on every login.
	if err := c.validateFlowCookiePrefix(); err != nil {
		return nil, err
	}
	if err := c.validateSessionOrg(); err != nil {
		return nil, err
	}

	// Warn on insecure config (http callback without InsecureCookie).
	if !c.InsecureCookie && strings.HasPrefix(c.CallbackURL, "http://") {
		c.Logger.Warn("CallbackURL uses http:// but InsecureCookie is false — cookies will not be sent; set InsecureCookie=true for non-HTTPS",
			slog.String(logKeyComponent, logComponent),
			slog.String("callback_url", c.CallbackURL),
		)
	}

	return key, nil
}
