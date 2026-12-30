package vaioidc

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
)

// Auth provides OIDC browser login for a single Keycloak client.
// Create with New(), mount Routes(), protect handlers with RequireSession().
type Auth struct {
	provider   *oidcProvider
	sessionKey []byte
	cfg        Config
	logger     *slog.Logger

	// flights deduplicates concurrent revalidations of one session in this
	// process (v0.30.0, go-vai-oidc#19). Zero value is ready.
	flights revalFlights
	// now is the clock revalidation reads; nil means time.Now. Tests set it.
	now func() time.Time
	// sessionOrgFlights shares the re-check of one sign-in's organisation
	// among concurrent requests (v0.44.0). Zero value is ready.
	sessionOrgFlights sessionOrgFlights
}

// New creates an Auth instance by performing OIDC discovery against Keycloak.
// The provided context controls the discovery HTTP call timeout.
// Returns a descriptive error wrapping ErrInvalidConfig or ErrDiscoveryFailed on failure.
// Never panics. Starts no goroutines.
func New(ctx context.Context, cfg Config) (*Auth, error) {
	// v0.43.0: whether applyDefaults is about to imply the verified gate, so
	// the boot log can say so (and name the opt-out) once it has a logger.
	verifiedImplied := cfg.RequireEmailDomain != "" && !cfg.AllowUnverifiedEmailDomain && !cfg.RequireEmailVerified
	cfg.applyDefaults()

	key, err := cfg.validate()
	if err != nil {
		return nil, err
	}

	// Both discovery sources populated is a config smell: IssuerURL wins and the
	// Keycloak convenience fields are silently ignored (see Config.discoveryURL).
	// Warn loudly rather than authenticate against a provider the operator may
	// not have intended.
	if cfg.IssuerURL != "" && (cfg.KeycloakURL != "" || cfg.Realm != "") {
		cfg.Logger.Warn("both IssuerURL and KeycloakURL/Realm are set; IssuerURL wins and the Keycloak fields are ignored",
			slog.String(logKeyComponent, logComponent))
	}

	// v0.8.0: wrap discover() in a jittered retry
	// budget so a cold-boot keycloak-not-yet-reachable race no longer
	// produces a permanently-broken consumer pod. Set
	// `Config.DiscoveryRetryBudget = -1` (or any negative) to opt out
	// and preserve the pre-v0.8.0 single-shot semantics.
	// v0.43.0: a domain gate implies RequireEmailVerified (applyDefaults). The
	// named opt-out keeps the domain-only gate, which is not an identity check,
	// so it is announced on every boot.
	if verifiedImplied {
		cfg.Logger.Info(logMsgVerifiedImplied,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyRequiredDomain, cfg.RequireEmailDomain),
			slog.String(logKeyOptOut, optOutFieldName))
	}
	if cfg.RequireEmailDomain != "" && cfg.AllowUnverifiedEmailDomain {
		cfg.Logger.Warn(logMsgDomainGateUnverified,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyRequiredDomain, cfg.RequireEmailDomain))
	}

	provider, err := discoverWithRetry(ctx, cfg.Logger, cfg.DiscoveryRetryBudget,
		cfg.discoveryURL(), cfg.ClientID, cfg.ClientSecret, cfg.CallbackURL, cfg.IssuerURLOverride, cfg.Scopes)
	if err != nil {
		return nil, err // discover() already wraps with ErrDiscoveryFailed
	}

	cfg.Logger.Info("go-vai-oidc initialized",
		slog.String(logKeyComponent, logComponent),
		slog.String(logKeyIssuer, cfg.discoveryURL()),
		slog.String(logKeyClientID, cfg.ClientID),
	)

	return &Auth{
		provider:   provider,
		sessionKey: key,
		cfg:        cfg,
		logger:     cfg.Logger,
	}, nil
}

// Routes returns a chi.Router with login, callback, and logout handlers.
// Mount at your preferred prefix: r.Mount("/auth", auth.Routes())
func (a *Auth) Routes() chi.Router {
	r := chi.NewRouter()
	r.Get(pathLogin, a.handleLogin)
	r.Get(pathCallback, a.handleCallback)
	r.Get(pathLogout, a.handleLogout)
	r.Post(pathLogout, a.handleLogout)
	// v0.19.0: session liveness, for a hidden tab's ping and an SPA's 401 trap.
	// Registered UNCONDITIONALLY, even when RevalidateInterval is zero: the
	// endpoint still answers truthfully about the local session, and a route
	// whose existence depends on config is a route whose 404 the caller cannot
	// tell apart from a signed-out answer.
	r.Get(pathSession, a.handleSession)
	// v0.20.0: silent identity reconciliation. Registered UNCONDITIONALLY for the
	// same reason pathSession is — a route whose existence depends on config is a
	// route whose 404 the caller cannot tell apart from a verdict. When the
	// feature is off it answers `disabled`, which is a truthful answer no caller
	// acts on.
	r.Get(pathSessionSync, a.handleSessionSync)
	// v0.21.0: the BROWSER half, owned here rather than copied into every
	// consumer. Registered unconditionally alongside the endpoint it drives — the
	// script asks the endpoint whether the feature is on and stops on `disabled`,
	// so a route that appeared and disappeared with config would only make the
	// opt-in expressible in two places instead of one.
	r.Get(pathSessionSyncScript, a.handleSessionSyncScript)
	// v0.21.0: the report a blocked browser makes about itself. ⛔ This is the
	// ONLY server-side signal any browser-side failure of session sync has.
	r.Post(pathSessionSyncBlocked, a.handleSessionSyncBlocked)
	return r
}

// RequireSession returns middleware that requires a valid session.
// If no valid session: redirects browsers to the login page, or returns 401 JSON for API clients.
func (a *Auth) RequireSession() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			payload, err := a.readSession(r)
			if err != nil {
				a.logger.Warn("session validation failed",
					slog.String(logKeyComponent, logComponent),
					slog.String(logKeyPath, r.URL.Path),
					slog.String(logKeyReason, unwrapReason(err)),
				)
				if wantsBrowser(r) {
					// ⚠️ THE DEEP LINK IS CARRIED, AND BEFORE v0.18.0 IT WAS SILENTLY
					// DISCARDED HERE. This refusal is the ONLY place a signed-out
					// browser request to a gated page is turned into a login, so a
					// static LoginPath meant every deep link — a shared admin URL, a
					// bookmarked report, a link in a ticket — sent the person to the
					// login screen and then to the service root, with no way for the
					// consumer to fix it: the wanted path exists only inside this
					// middleware. Two consumer repositories were surveyed with exactly
					// this defect and neither could have repaired it from its own side.
					//
					// The value is r.URL.RequestURI() — the request's OWN path and query,
					// so it is same-origin by construction rather than by validation —
					// and handleLogin re-validates it through isValidRedirect anyway,
					// which is the check that matters for the round trip through the
					// state cookie.
					target := a.cfg.LoginPath
					if rt := r.URL.RequestURI(); isValidRedirect(rt) {
						target = appendQueryParam(target, queryParamRedirect, rt)
					}
					http.Redirect(w, r, target, http.StatusFound)
					return
				}
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
				return
			}

			// v0.19.0: the revalidation floor. A cookie that decrypts and has not
			// passed its own Exp is no longer sufficient — when the floor is
			// configured and has elapsed, the IdP is asked whether this person is
			// still signed in, and an explicit refusal is handled here rather than
			// deferred to whatever the handler does with a stale identity.
			payload, revErr := a.maybeRevalidate(w, r, payload)
			if revErr != nil {
				a.unauthenticated(w, r)
				return
			}

			// v0.44.0: the sign-in's organisation (Config.SessionOrg). The
			// library's own routes and ExemptPaths are never judged.
			var verdict sessionOrgVerdict
			payload, verdict = a.judgeSessionOrg(w, r, payload, false)
			switch verdict {
			case sessionOrgAnswered:
				return
			case sessionOrgEnded, sessionOrgAnonymous:
				a.unauthenticated(w, r)
				return
			case sessionOrgServe:
			}

			// v0.30.0 (go-vai-oidc#20): the payload THIS request was served with
			// — possibly revalidated, re-resolved, with a rotated refresh token —
			// travels on the context, so UpdateSession and AccessToken build on
			// it instead of on the stale cookie the request carried.
			ctx := contextWithUser(r.Context(), payload.toUser())
			ctx = contextWithSession(ctx, payload, nil)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// unauthenticated turns a refused request into the same two answers
// RequireSession gives a session-less one: a browser is sent to the login page
// carrying its own deep link, an API client gets 401 JSON.
//
// It is a separate function because v0.19.0 gave RequireSession a SECOND refusal
// path (a revoked session) and the two must stay identical — a revoked session
// that produced a different answer from an absent one would be a second, subtly
// divergent definition of "signed out".
func (a *Auth) unauthenticated(w http.ResponseWriter, r *http.Request) {
	if wantsBrowser(r) {
		target := a.cfg.LoginPath
		if rt := r.URL.RequestURI(); isValidRedirect(rt) {
			target = appendQueryParam(target, queryParamRedirect, rt)
		}
		http.Redirect(w, r, target, http.StatusFound)
		return
	}
	writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "authentication required"})
}

// OptionalSession returns middleware that sets User in context if a valid session exists,
// but does not block the request if there is no session.
func (a *Auth) OptionalSession() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			payload, err := a.readSession(r)
			if err == nil {
				// v0.19.0: revalidate here too. ⛔ Leaving it out of the OPTIONAL
				// path would be the more dangerous omission, not the safer one:
				// this is the middleware every public-facing page runs under, so a
				// signed-out person would keep being rendered as signed in — the
				// "you are logged in as …" chrome, the account menu, the personalised
				// content — on every product they never explicitly navigated a gated
				// route in. A revoked session simply becomes an anonymous request,
				// which is what OptionalSession already does with no session at all.
				payload, err = a.maybeRevalidate(w, r, payload)
			}
			if err == nil {
				// v0.44.0: a write is a write on an optional route too; a read
				// that cannot be given an organisation is served as anonymous.
				var verdict sessionOrgVerdict
				r = withSessionOrgPendingHolder(r)
				payload, verdict = a.judgeSessionOrg(w, r, payload, true)
				switch verdict {
				case sessionOrgAnswered:
					return
				case sessionOrgEnded:
					err = ErrSessionRevoked
				case sessionOrgAnonymous:
					err = ErrNoSession
				case sessionOrgServe:
				}
			}
			if err == nil {
				ctx := contextWithUser(r.Context(), payload.toUser())
				r = r.WithContext(contextWithSession(ctx, payload, nil))
			} else {
				// v0.30.0: record that the middleware decided there is NO
				// session, so UpdateSession cannot rebuild a revoked one from
				// the cookie this request still carries.
				r = r.WithContext(contextWithSession(r.Context(), nil, err))
			}
			next.ServeHTTP(w, r)
		})
	}
}

// SkipPaths returns the auth route paths that should bypass charonmw.
// Use with charonmw: append(mySkipPaths, auth.SkipPaths()...)
//
// ⚠️ pathSession joined this list in v0.19.0 WITH the route itself. An auth route
// that charonmw does not skip is an auth route nobody can reach, and the symptom
// — the liveness ping failing — is indistinguishable from the answer it exists to
// give, so the ping would report every session dead and every product would sign
// its users out on a timer.
func (a *Auth) SkipPaths() []string {
	return []string{pathLogin, pathCallback, pathLogout, pathSession, pathSessionSync, pathSessionSyncScript, pathSessionSyncBlocked}
}

// SkipPathsWithPrefix returns the auth route paths prefixed with the given mount path.
// Use when mounting at a custom prefix: auth.SkipPathsWithPrefix("/auth")
//
// ⛔ IT IS DERIVED FROM SkipPaths(), NOT A SECOND LIST. It was a hand-written
// copy until v0.19.0, and adding pathSession is exactly the change that would
// have been made in one of them and forgotten in the other — leaving every
// consumer that mounts at a prefix (which is all of them, at "/auth") with a
// liveness endpoint charonmw blocks, whose failure is indistinguishable from the
// dead session it is meant to report.
func (a *Auth) SkipPathsWithPrefix(prefix string) []string {
	base := a.SkipPaths()
	out := make([]string, len(base))
	for i, p := range base {
		out[i] = prefix + p
	}
	return out
}

// UpdateSession reads the current session, applies the mutation function to the User,
// and writes the updated session back as a new cookie. IDToken and Exp are preserved,
// and so is AuthTime (v0.28.0): a mutation of User.AuthTime is not persisted.
// Use this for org selection (setting OrgID after login) or updating Claims.
//
// v0.30.0 (go-vai-oidc#20): "the current session" is the one the session
// middleware served THIS request with, when RequireSession or OptionalSession
// ran — including a revalidation or re-resolution that happened on this same
// request. Before v0.30.0 it rebuilt from the cookie the request CARRIED, and
// its Set-Cookie (written later) won: a re-resolution was reverted (a removed
// member got the login-time memberships back), a rotated refresh token was
// lost (the next revalidation then read invalid_grant and signed the person
// out), and LastValidated / Exp went backwards. Without middleware it reads
// the cookie, as before. When OptionalSession decided there is no session (for
// example, it was revoked on this request), UpdateSession returns that error
// rather than resurrecting the session from the cookie.
func (a *Auth) UpdateSession(w http.ResponseWriter, r *http.Request, mutate func(*User)) error {
	if mutate == nil {
		return nil
	}
	payload, err := a.currentSession(r)
	if err != nil {
		return err
	}
	if err := a.refuseUnseatedSession(payload); err != nil {
		return err
	}
	user := payload.toUser()
	mutate(user)
	a.applyUserMutation(payload, user)
	return setSessionCookie(w, payload, a.sessionKey, a.cfg.CookieName, a.cfg.CookiePath, a.cfg.secureCookie(), a.logger)
}

// Session returns the session r is served with, WITHOUT any side effect: it
// never revalidates against the IdP, never rotates or refreshes a token, never
// re-encrypts the payload and never writes a cookie (v0.31.0, go-vai-oidc#22).
//
// ⛔ IT IS NOT AN AUTHENTICATION GATE. Revalidation (Config.RevalidateInterval)
// is the only mechanism that notices a person who signed out, was disabled or
// had their session revoked at the IdP, and Session skips it by design — so a
// session the IdP has already ended is returned as valid until its own Exp. Use
// it only on a request that already passed RequireSession or OptionalSession
// (which did revalidate), or where reading a possibly-stale identity is
// acceptable. To decide whether to SERVE a request, use the middleware.
//
// What it does check is everything the middleware checks short of the IdP:
// the cookie (or its chunk set) is reassembled, authenticated and decrypted by
// the same decoder, and the session's own expiry is enforced. The errors are
// the middleware's sentinels — ErrNoSession, ErrSessionInvalid,
// ErrSessionExpired — and, when OptionalSession decided on this request that
// there is no session (for example ErrSessionRevoked), that decision.
//
// When a session middleware ran, the answer is the payload it served the
// request with — including a revalidation, a re-resolution or an UpdateSession
// made earlier on this same request — exactly as UpdateSession and AccessToken
// see it. Without middleware it decodes the request cookie.
//
// The returned User is a deep copy: mutating it changes neither the session
// nor a later call's answer. Persist a change with UpdateSession or
// UpdateSessionIf.
func (a *Auth) Session(r *http.Request) (*User, error) {
	payload, err := a.currentSession(r)
	if err != nil {
		return nil, err
	}
	if err := a.refuseUnseatedSession(payload); err != nil {
		return nil, err
	}
	return payload.toUser().clone(), nil
}

// UpdateSessionIf is UpdateSession that writes the cookie only when mutate
// reports a change (v0.31.0, go-vai-oidc#22). It reports whether it wrote.
//
// It exists for the read-mostly handler that must not write a cookie it has no
// reason to write: every Set-Cookie of the session re-sends the refresh token
// THIS request carried, so a needless write from one tab can overwrite a
// rotation another tab made a moment earlier — and the next revalidation then
// presents a revoked token and signs the person out.
//
// mutate receives a deep copy. When it returns false nothing is persisted —
// neither the cookie nor the request-scoped session a later UpdateSession on
// this request builds on — even if the copy was modified. When it returns
// true the change is applied exactly as UpdateSession applies it (IDToken, Exp
// and AuthTime preserved).
func (a *Auth) UpdateSessionIf(w http.ResponseWriter, r *http.Request, mutate func(*User) bool) (bool, error) {
	if mutate == nil {
		return false, nil
	}
	payload, err := a.currentSession(r)
	if err != nil {
		return false, err
	}
	if err := a.refuseUnseatedSession(payload); err != nil {
		return false, err
	}
	user := payload.toUser().clone()
	if !mutate(user) {
		return false, nil
	}
	a.applyUserMutation(payload, user)
	if err := setSessionCookie(w, payload, a.sessionKey, a.cfg.CookieName, a.cfg.CookiePath, a.cfg.secureCookie(), a.logger); err != nil {
		return false, err
	}
	return true, nil
}

// VerifyIDToken cryptographically verifies a raw Keycloak ID-token JWT
// against the OIDC provider's published JWKS and returns the extracted
// User. v0.11.0+.
//
// Intended for consumers that obtain an ID token via an alternate
// Keycloak grant (most commonly Resource Owner Password Credentials —
// ROPC — backing an inline-login form) and need the SAME trust guarantee
// the Authorization Code flow provides: the token was signed by Keycloak
// (RS256/ES256 via JWKS), the issuer matches the configured realm, the
// audience matches the configured ClientID, and the token has not
// expired. Reuses the same `*gooidc.IDTokenVerifier` that `handleCallback`
// uses — kept in lockstep with the standard flow.
//
// On success returns a *User identical in shape to the one produced by
// the callback path (Sub/Email/Name/Claims populated from id_token
// claims per Config.ExtraClaims).
//
// On any verification failure (bad signature, wrong audience, expired,
// malformed) returns an error wrapping ErrTokenVerification. Callers
// can detect via errors.Is(err, ErrTokenVerification).
//
// Never panics. No goroutines.
func (a *Auth) VerifyIDToken(ctx context.Context, rawIDToken string) (*User, error) {
	if rawIDToken == "" {
		return nil, fmt.Errorf("verify id_token: empty token: %w", ErrTokenVerification)
	}
	idToken, err := a.provider.verifier.Verify(ctx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("verify id_token: %w", errors.Join(ErrTokenVerification, err))
	}
	return a.provider.extractUser(idToken, a.logger, a.cfg.ExtraClaims), nil
}

// IssueSession writes a vai-oidc session cookie for the given user WITHOUT
// going through the Authorization Code redirect flow. v0.10.0+.
//
// Intended for consumers that obtain the user's identity through an
// alternate Keycloak grant (most commonly Resource Owner Password
// Credentials — ROPC — for an inline credential form on the consumer's
// own /login surface). The caller is responsible for:
//
//   - Performing the credential exchange against Keycloak (e.g. POST to
//     `<issuer>/protocol/openid-connect/token` with `grant_type=password`).
//   - Validating the resulting ID token (signature, audience, expiry).
//   - Mapping the token claims to a `*User`.
//
// On success this cookie is, to every consumer-visible surface, the same
// as one issued by `handleCallback` — same encryption key, same TTL
// (cfg.SessionTTL), same cookie attributes. Downstream middleware
// (`RequireSession`, `OptionalSession`) treats the resulting session
// exactly as if the user had come through the standard flow.
//
// ⚠️ v0.22.0: the payload DOES record that it was grant-minted (an
// internal field, never exposed on User), because session sync must tell
// the two apart. This browser never held a provider SSO cookie for the
// grant, so `prompt=none` answering `login_required` is not a sign-out of
// this session — sync answers SessionSyncNotApplicable and leaves it alone.
// A browser SSO session for a DIFFERENT subject still clears it (switched).
//
// `rawIDToken` is stored in the encrypted payload so RP-Initiated Logout
// can hand it back to Keycloak as `id_token_hint`. Pass the empty string
// if the consumer doesn't have the raw JWT (logout falls back to the
// standard cookie clear without the federated step).
//
// Mirrors the encryption + cookie-writing path used at the end of
// `handleCallback` — kept in lockstep with that code path.
func (a *Auth) IssueSession(w http.ResponseWriter, r *http.Request, user *User, rawIDToken string) error {
	if user == nil {
		return ErrSessionInvalid
	}
	// v0.43.0: the caller's alternate grant passes the same identity gates as
	// the login callback (ErrEmailNotVerified, ErrEmailClaimMissing,
	// ErrEmailDomainMismatch), so this entry point cannot mint a session that
	// the configured gates would refuse.
	if gateErr := a.identityGates(user); gateErr != nil {
		return gateErr
	}
	// Build the user-visible fields via fromUser so EVERY field that round-trips
	// through a User is persisted — kept in lockstep with handleCallback. A
	// hand-rolled literal here silently dropped Mbs (v0.14.0) and Rls (v0.15.0),
	// leaving inline-login (ROPC) sessions without their membership set (multi-org
	// pickers broke) and without realm roles. IDToken + Exp are session-only (not
	// on User), so they are set directly and fromUser preserves them.
	// v0.19.0: the caller's alternate grant (ROPC) was itself an IdP
	// interaction, so the anchor is recorded here too.
	//
	// ⚠️ A SESSION ISSUED THIS WAY IS STILL UNREVALIDATABLE: this entry point
	// takes no refresh token, so the floor will find nothing to ask with and
	// will fail OPEN for the whole life of the cookie. A consumer that wants
	// sign-out propagation on its inline-login path must either stop using it or
	// gain a way to hand the refresh token over.
	issuedAt := time.Now().UTC()
	payload := &sessionPayload{
		IDToken:       rawIDToken,
		Exp:           issuedAt.Add(a.cfg.SessionTTL).Unix(),
		LastValidated: issuedAt.Unix(),
		// v0.22.0: marked so session sync does not read this browser's
		// (necessarily absent) provider session as a sign-out. See Src.
		Src: sessionSourceGrant,
		// v0.28.0: the caller's alternate grant is the authentication, and the
		// caller vouches for its time (VerifyIDToken fills it from the token).
		Aut: unixOrZero(user.AuthTime),
	}
	payload.fromUser(user)
	// v0.44.0: ⛔ a session minted here is NEVER covered by the one-organisation
	// contract. The credential exchange happened server-side, so the identity
	// provider's sign-in it opened is one no browser cookie knows: the backend's
	// choice page would record the choice under ANOTHER sign-in, and the next
	// check would ask again — an endless loop. It runs today's path.
	payload.So = nil
	return setSessionCookie(w, payload, a.sessionKey, a.cfg.CookieName, a.cfg.CookiePath, a.cfg.secureCookie(), a.logger)
}

// AccessToken returns a currently-valid Keycloak access token for the
// logged-in user, refreshing it transparently via the stored refresh token
// when it has expired. v0.12.0+.
//
// Requires Config.RetainTokens=true AND a session created after retention was
// enabled; otherwise returns ErrTokensNotRetained. The returned token is the
// raw Keycloak access-token JWT, intended to be forwarded as
// `Authorization: Bearer <token>` to a downstream API that validates Keycloak
// access tokens directly (e.g. charon /api/v1/keys for self-service API-key
// minting). Note the downstream's audience requirement: the access token must
// carry an `aud` the downstream accepts (a Keycloak audience-mapper concern,
// not handled here — vai-oidc forwards the token opaquely).
//
// When a refresh occurs, the rotated access+refresh tokens are persisted back
// into the session cookie (hence the ResponseWriter); the session's own TTL
// (Exp) is preserved. A persist failure is non-fatal — the freshly-obtained
// valid token is still returned, with a logged warning.
//
// Errors: ErrNoSession / ErrSessionExpired / ErrSessionInvalid (no usable
// session), ErrTokensNotRetained (retention off or pre-retention session),
// ErrTokenRefreshFailed (access token expired and refresh failed → treat as
// re-authentication required). Never panics. No goroutines.
func (a *Auth) AccessToken(w http.ResponseWriter, r *http.Request) (string, error) {
	if !a.cfg.RetainTokens {
		return "", ErrTokensNotRetained
	}
	// v0.30.0: the session this request was served with, not the cookie it
	// carried — the middleware may have rotated the refresh token already.
	payload, err := a.currentSession(r)
	if err != nil {
		return "", err
	}
	if err := a.refuseUnseatedSession(payload); err != nil {
		return "", err
	}
	if payload.AccessToken == "" {
		// Session predates retention (e.g. an IssueSession cookie) or tokens
		// were never stored — the caller must re-login to obtain them.
		return "", ErrTokensNotRetained
	}

	fresh, err := a.provider.refreshedToken(r.Context(), payload.AccessToken, payload.RefreshToken, payload.AccessTokenExp)
	if err != nil {
		return "", err // already wraps ErrTokenRefreshFailed
	}

	// Persist rotated tokens if the access token changed (Keycloak rotates
	// refresh tokens by default). Preserve the session Exp.
	if fresh.AccessToken != payload.AccessToken {
		payload.AccessToken = fresh.AccessToken
		payload.AccessTokenExp = fresh.Expiry.Unix()
		if fresh.RefreshToken != "" {
			payload.RefreshToken = fresh.RefreshToken
		}
		if writeErr := setSessionCookie(w, payload, a.sessionKey, a.cfg.CookieName, a.cfg.CookiePath, a.cfg.secureCookie(), a.logger); writeErr != nil {
			a.logger.Warn(logMsgTokenPersistFail,
				slog.String(logKeyComponent, logComponent),
				slog.String(logKeyError, writeErr.Error()),
			)
		} else {
			a.logger.Debug(logMsgTokenRefreshed,
				slog.String(logKeyComponent, logComponent),
				slog.String(logKeySub, payload.Sub),
			)
		}
	}

	return fresh.AccessToken, nil
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

// handleLogin initiates the OIDC Authorization Code Flow with PKCE.
func (a *Auth) handleLogin(w http.ResponseWriter, r *http.Request) {
	// v0.28.0: a malformed max_age is REFUSED, never dropped — dropping it would
	// silently turn a step-up into an ordinary login.
	maxAge, maxAgeRequested, maxAgeOK := parseMaxAge(r.URL.Query().Get(queryParamMaxAge))
	if !maxAgeOK {
		a.logger.Warn(logMsgMaxAgeInvalid,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyClientIP, clientIP(r)),
		)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errBodyInvalidMaxAge})
		return
	}
	// v0.38.0: kc_action is allowlisted (UPDATE_PASSWORD only) and anything
	// else is REFUSED, never dropped — a dropped value would silently turn a
	// password change into an ordinary login (passwordaction.go).
	kcAction, kcActionRequested, kcActionOK := parseKCAction(r.URL.Query().Get(queryParamKCAction))
	if !kcActionOK {
		a.logger.Warn(logMsgKCActionInvalid,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyClientIP, clientIP(r)),
		)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": errBodyInvalidKCAction})
		return
	}

	state, err := generateState()
	if err != nil {
		a.logger.Error("failed to generate OIDC state",
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyError, err.Error()),
		)
		http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
		return
	}

	verifier, challenge, err := generatePKCE()
	if err != nil {
		a.logger.Error("failed to generate PKCE",
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyError, err.Error()),
		)
		http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
		return
	}

	// Capture and validate redirect param.
	redirect := r.URL.Query().Get(queryParamRedirect)
	if !isValidRedirect(redirect) {
		redirect = ""
	}

	// v0.37.0: every cookie of this flow is named by its own state, so a second
	// login started in another tab cannot overwrite it (flowcookies.go).
	a.makeRoomForFlow(w, r)
	flow := flowSuffix(state)
	// The state + redirect in one cookie (pipe-delimited), led by the start time
	// the cap evicts by; an over-long redirect is dropped (maxFlowRedirectBytes).
	stateValue := flowStateValue(a.clock().UnixMilli(), state, redirect)
	setOIDCCookie(w, a.cfg.flowCookie(cookieOIDCState, flow), stateValue, a.cfg.CookiePath, a.cfg.secureCookie())
	setOIDCCookie(w, a.cfg.flowCookie(cookiePKCEVerifier, flow), verifier, a.cfg.CookiePath, a.cfg.secureCookie())
	if maxAgeRequested {
		// The callback must know max_age was asked for (auth_time becomes
		// REQUIRED) and when the login started (the bound is measured from it).
		// ⚠ Per flow, so a stale marker from an abandoned step-up can no longer
		// make an ordinary login demand auth_time: a new flow never inherits one.
		setOIDCCookie(w, a.cfg.flowCookie(cookieOIDCMaxAge, flow), maxAgeCookieValue(maxAge, time.Now().UTC()), a.cfg.CookiePath, a.cfg.secureCookie())
	}
	if kcActionRequested {
		// The callback must know this flow asked for an action: it then reports
		// kc_action_status and survives a code-less (cancelled) return.
		setOIDCCookie(w, a.cfg.flowCookie(cookieOIDCKCAction, flow), kcAction, a.cfg.CookiePath, a.cfg.secureCookie())
	}

	// v0.5.0: forward selected query params from /auth/login to
	// Keycloak's authorize endpoint. `kc_idp_hint` skips Keycloak's
	// own login page and federates directly to the named IdP
	// (typical use: kc_idp_hint=google). `prompt` forces a fresh
	// credential prompt. Other unknown params are dropped — only
	// the IdP whitelist below is forwarded so a malicious caller
	// cannot inject arbitrary OAuth params.
	extra := authCodeExtras(r)
	if maxAgeRequested {
		extra[queryParamMaxAge] = strconv.FormatInt(maxAge, 10)
	}
	if kcActionRequested {
		extra[queryParamKCAction] = kcAction
	}
	authURL := a.provider.authCodeURL(state, challenge, extra)

	a.logger.Debug("OIDC login redirect",
		slog.String(logKeyComponent, logComponent),
		slog.String(logKeyClientIP, clientIP(r)),
	)

	http.Redirect(w, r, authURL, http.StatusFound)
}

// authCodeExtras returns the whitelisted /auth/login query params
// to forward to the authorize endpoint. v0.5.0 ships kc_idp_hint
// + prompt; future cycles may extend (e.g. login_hint) — each
// addition is a deliberate decision so unknown params can't slip
// through silently. v0.28.0's max_age is NOT here: it is validated
// and forwarded by handleLogin, because it also arms the callback's
// auth_time check.
func authCodeExtras(r *http.Request) map[string]string {
	out := map[string]string{}
	q := r.URL.Query()
	for _, k := range []string{"kc_idp_hint", "prompt"} {
		if v := q.Get(k); v != "" {
			out[k] = v
		}
	}
	return out
}

// handleCallback processes the OIDC callback from Keycloak.
//
// ⛔ TWO DIFFERENT ROUND TRIPS LAND HERE, AND THE MARKER COOKIE IS WHAT
// SEPARATES THEM. A login callback mints a session; a session-sync callback
// (v0.20.0) mints nothing and may CLEAR one. They share this URL because every
// realm client in this fleet registers an EXACT redirect URI — see
// cookieOIDCSync for why a second registered URI was refused as a cost.
func (a *Auth) handleCallback(w http.ResponseWriter, r *http.Request) {
	flow := a.callbackFlow(r)
	_, syncErr := r.Cookie(a.cfg.flowCookie(cookieOIDCSync, flow))
	isSync := syncErr == nil

	// v0.32.0: opt-in refusal of a callback the browser says a same-site page
	// navigated to. Nothing is cleared, so a genuine login in flight survives
	// the attacker's attempt.
	if a.cfg.RejectSameSiteCallback && isSameSiteNavigation(r) {
		if isSync {
			w.Header().Set(headerCacheControl, cacheControlNoStore)
			a.syncFailOpen(w, logReasonSyncSameSiteCallback, nil)
			return
		}
		a.logger.Warn(logMsgSameSiteCallback,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeySecFetchSite, r.Header.Get(headerSecFetchSite)),
			slog.String(logKeyClientIP, clientIP(r)),
		)
		http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
		return
	}

	if isSync {
		a.handleSyncCallback(w, r, flow)
		return
	}
	a.handleLoginCallback(w, r, flow)
}

// refuseDuplicateFlowCookies logs a tossed duplicate, clears this host's own
// flow cookies (a cookie planted on a parent domain cannot be cleared from
// here, which is why CookieHostPrefix is the fix) and ends the login at
// LogoutRedirect — the existing refusal path.
func (a *Auth) refuseDuplicateFlowCookies(w http.ResponseWriter, r *http.Request, flow string, err error) {
	a.logger.Warn(logMsgFlowCookieDuplicate,
		slog.String(logKeyComponent, logComponent),
		slog.String(logKeyError, err.Error()),
		slog.String(logKeyClientIP, clientIP(r)),
	)
	a.clearFlowCookies(w, flow)
	http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
}

// handleLoginCallback is the authorization-code callback that MINTS a session.
func (a *Auth) handleLoginCallback(w http.ResponseWriter, r *http.Request, flow string) {
	// Read and clear OIDC cookies immediately.
	// v0.32.0: uniqueCookie, not r.Cookie — a second cookie of the same name is
	// a tossed one, and r.Cookie would read whichever the browser sent first.
	stateCookie, err := uniqueCookie(r, a.cfg.flowCookie(cookieOIDCState, flow))
	if errors.Is(err, errDuplicateCookie) {
		a.refuseDuplicateFlowCookies(w, r, flow, err)
		return
	}
	if err != nil {
		a.logger.Warn("OIDC callback: missing state cookie",
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyClientIP, clientIP(r)),
		)
		http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
		return
	}

	pkceCookie, err := uniqueCookie(r, a.cfg.flowCookie(cookiePKCEVerifier, flow))
	if errors.Is(err, errDuplicateCookie) {
		a.refuseDuplicateFlowCookies(w, r, flow, err)
		return
	}
	if err != nil {
		a.logger.Warn("OIDC callback: missing PKCE cookie",
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyClientIP, clientIP(r)),
		)
		http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
		return
	}

	// v0.38.0: was this flow a kc_action login (passwordaction.go)?
	isKCAction, kcErr := a.kcActionFlow(r, flow)
	if kcErr != nil {
		a.refuseDuplicateFlowCookies(w, r, flow, kcErr)
		return
	}

	// v0.28.0: the max_age marker is read below (the request still carries it)
	// and cleared here with the others, so no later login inherits it.
	// v0.37.0: only THIS flow's cookies — another tab's login stays intact.
	a.clearFlowCookies(w, flow)

	// Parse state: "state" or "state|redirect".
	storedState, storedRedirect := parseStateCookie(stateCookie.Value)

	// v0.38.0: Keycloak can answer a cancelled or failed application-initiated
	// action WITHOUT a code (error=access_denied, or nothing at all on older
	// releases). That is not a failed login: the person keeps the session they
	// have and returns where they were, with a status — never LogoutRedirect.
	if isKCAction && a.handleKCActionWithoutCode(w, r, storedState, storedRedirect) {
		return
	}

	// Check for IdP error.
	if errParam := r.URL.Query().Get(queryParamError); errParam != "" {
		a.logger.Warn("OIDC callback: IdP returned error",
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyReason, errParam),
			slog.String("error_description", r.URL.Query().Get(queryParamErrorDescription)),
		)
		http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
		return
	}

	// Validate state (constant-time comparison).
	queryState := r.URL.Query().Get(queryParamState)
	if queryState == "" || subtle.ConstantTimeCompare([]byte(queryState), []byte(storedState)) != 1 {
		a.logger.Warn("OIDC callback: state mismatch",
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyClientIP, clientIP(r)),
		)
		http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
		return
	}

	// Get authorization code.
	code := r.URL.Query().Get(queryParamCode)
	if code == "" {
		a.logger.Warn("OIDC callback: missing code parameter",
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyClientIP, clientIP(r)),
		)
		http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
		return
	}

	// Exchange code for tokens.
	token, rawIDToken, idToken, err := a.provider.exchange(r.Context(), code, pkceCookie.Value)
	if err != nil {
		a.logger.Warn("OIDC callback: token exchange failed",
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyError, err.Error()),
			slog.String(logKeyClientIP, clientIP(r)),
		)
		http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
		return
	}

	// Extract user claims.
	user := a.provider.extractUser(idToken, a.logger, a.cfg.ExtraClaims)

	// v0.28.0: a login that requested max_age REQUIRES auth_time, and a recent
	// enough one (OIDC Core §3.1.3.7 rule 13). Before the gates and the
	// resolver, so a refused step-up has no resolver side effects.
	authTime := user.AuthTime
	if !a.verifyRequestedMaxAge(r, flow, authTime) {
		http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
		return
	}

	// The login gates and the UserResolver (v0.25.0: one function, shared with
	// revalidation's re-resolution, so the two cannot drift apart). The log
	// lines stay here, byte-identical to v0.24.0, because they name the login.
	admitted, admitErr := a.admitIdentity(r.Context(), AdmissionLogin, user)
	if admitErr != nil {
		a.logLoginRefusal(r, user, admitErr)
		http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
		return
	}
	user = admitted

	// Create and encrypt session. Build the user-visible fields via fromUser so
	// EVERY field that round-trips through a User (incl. Memberships, v0.14.0)
	// is persisted — a hand-rolled literal here silently dropped Mbs in v0.14.0,
	// leaving multi-org pickers without their membership set. IDToken + Exp are
	// session-only (not on User), so they are set directly and fromUser preserves
	// them.
	// v0.19.0: the code exchange that produced this session IS an IdP
	// interaction, so the session starts with the IdP's word for it and the
	// anchor is RECORDED rather than derived. validationAnchor's fallback stays
	// for sessions that predate this field, but no session minted here needs it.
	issuedAt := time.Now().UTC()
	payload := &sessionPayload{
		IDToken:       rawIDToken,
		Exp:           issuedAt.Add(a.cfg.SessionTTL).Unix(),
		LastValidated: issuedAt.Unix(),
		// v0.28.0: from the VERIFIED ID token, captured before the resolver ran,
		// so a resolver that builds a fresh User cannot drop or move it.
		Aut: unixOrZero(authTime),
	}
	payload.fromUser(user)
	// v0.44.0: the backend's answer about this sign-in's organisation was given
	// just now; the copy starts its age here.
	if payload.So != nil {
		payload.So.At = issuedAt.UnixMilli()
	}

	// Optionally retain the access+refresh tokens so the service
	// can later forward a valid Keycloak access token to a downstream API.
	if a.cfg.RetainTokens && token != nil {
		payload.AccessToken = token.AccessToken
		payload.RefreshToken = token.RefreshToken
		payload.AccessTokenExp = token.Expiry.Unix()
	}

	if err := setSessionCookie(w, payload, a.sessionKey, a.cfg.CookieName, a.cfg.CookiePath, a.cfg.secureCookie(), a.logger); err != nil {
		a.logger.Error("OIDC callback: failed to set session cookie",
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyError, err.Error()),
		)
		http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
		return
	}

	a.logger.Info("login successful",
		slog.String(logKeyComponent, logComponent),
		slog.String(logKeySub, user.Sub),
		slog.String(logKeyEmail, user.Email),
		slog.String(logKeyClientIP, clientIP(r)),
	)

	// Redirect to the stored deep link, else to where this service says a
	// successful login belongs.
	//
	// ⚠️ THAT SECOND HALF WAS A HARD-CODED "/" UNTIL v0.18.0, WITH NO CONFIG FIELD,
	// AND IT WAS BROKEN FOR EVERY CONSUMER WHOSE UI IS NOT AT THE ROOT — in two
	// different ways, one loud and one silent. A service that serves its UI under
	// a prefix and registers nothing at "/" answered **404 on every successful
	// login**; a service that serves a public marketing site at "/" landed every
	// signed-in administrator on the marketing homepage, with no error anywhere.
	// Neither could be fixed from the consumer side, because this line was not
	// configurable.
	target := a.postLoginTarget(storedRedirect)
	// v0.38.0: a kc_action login reports the action's outcome to the target;
	// only a recognised status is echoed, and only for a kc_action flow.
	if isKCAction {
		if status := kcActionCallbackStatus(r, false); status != "" {
			target = appendQueryParam(target, queryParamKCActionStatus, status)
		}
	}

	// ⚠️ THE IDENTITY BACKEND'S DECISION OVERRIDES THE CONSUMER'S DESTINATION,
	// AND ONLY HERE (v0.18.0).
	//
	// Before this arm existed, a first-time human had exactly two possible fates:
	// silently adopt whichever organization the backend listed first — which for
	// anyone who used a sibling product earlier is an auto-minted personal
	// workspace they cannot get off — or be bounced to a logout page. Neither is
	// onboarding, and there was no hook anywhere in this file where a third
	// answer could be given.
	//
	// ⚠️ THE VALUE IS DELIBERATELY NOT PASSED THROUGH isValidRedirect. That helper
	// enforces a same-origin RELATIVE path because the value it guards comes from
	// the BROWSER (`/auth/login?redirect=…`). A landing URL is the opposite kind
	// of value — absolute and cross-origin by construction, from the body of an
	// authenticated server-to-server response — so isValidRedirect would reject
	// every correct one. It is validated instead by the resolver that produced it,
	// which is the only component that knows which backend it is talking to; see
	// obolresolver.admitLanding for what is checked and why.
	//
	// ⚠️ EVERY ARM OF RedirectTarget FAILS TOWARDS `target`, never away from it: a
	// nil decision, an unrecognised one, and one that wants a redirect but names
	// no URL all leave this login ending exactly where it used to.
	if landingURL, ok := user.Landing.RedirectTarget(); ok {
		if returnTo := a.landingConsumerReturnTo(target); returnTo != "" {
			landingURL = appendQueryParam(landingURL, queryParamConsumerReturnTo, returnTo)
		}
		a.logger.Info(logMsgLandingRedirect,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeySub, user.Sub),
			slog.String(logKeyLandingDecision, user.Landing.Decision),
			slog.String(logKeyTarget, target),
		)
		http.Redirect(w, r, landingURL, http.StatusFound)
		return
	}

	http.Redirect(w, r, target, http.StatusFound)
}

// postLoginTarget picks where a SUCCESSFUL login lands: the deep link the
// browser was heading to, else this service's configured destination.
//
// ⚠️ IT IS A FUNCTION SO IT CAN BE DRIVEN BY A TEST. handleCallback needs a full
// authorization-code exchange to reach its final redirect, so a decision left
// inline there is a decision nothing exercises — and a config field whose only
// reader is unreachable from any test READS AS BUILT while doing nothing.
func (a *Auth) postLoginTarget(storedRedirect string) string {
	// The stored value rode a browser-held cookie: re-validate rather than
	// trust that /auth/login did (go-vai-oidc#30).
	if storedRedirect != "" && isValidRedirect(storedRedirect) {
		return storedRedirect
	}
	return a.cfg.PostLoginRedirect
}

// consumerReturnTo turns the consumer-side post-login target into an ABSOLUTE
// URL on this service's own origin, so the identity backend can send the person
// back once its flow finishes. Returns "" when there is nothing worth carrying.
//
// ⚠️ THE ORIGIN COMES FROM CallbackURL AND NOT FROM THE REQUEST. A request-derived
// scheme is wrong behind a TLS-terminating proxy — the commonest deployment here
// — and would emit an `http://` return address for an `https://` service.
// CallbackURL is configured, absolute, and already registered with the provider,
// so it is the authoritative statement of where this service lives.
//
// ⚠️ IT IS CARRIED UNDER ITS OWN PARAMETER NAME, NOT UNDER `return_to`, AND THE
// NAME IS THE SAFETY PROPERTY. `return_to` is a widely-used SAME-ORIGIN
// convention in these products, and obol's own login screen already refuses a
// value on it that is not a relative path. Handing a cross-origin absolute URL
// to that convention would either be silently dropped (harmless but confusing)
// or, the first time somebody widened the reader, become an open redirect on the
// identity backend. A distinct name means the value can only be consumed by code
// written knowing it is cross-origin — which must validate the origin against an
// allow-list before honouring it.
//
// ⚠️ AND NOTHING HONOURS IT YET, WHICH IS WHY IT IS RECORDED RATHER THAN RELIED
// ON: the information exists only here, at the moment the consumer knows both
// its own origin and where the person was heading, so dropping it would make a
// later resume impossible without changing this file again.
func (a *Auth) consumerReturnTo(target string) string {
	if target == "" || target == "/" {
		// Nothing was deep-linked; the person was heading to the service root,
		// which is where they will go anyway once the backend's flow finishes.
		return ""
	}
	if !isValidRedirect(target) {
		// Should be unreachable — `target` is either "/" or a value
		// isValidRedirect already admitted at /auth/login — but a caller-supplied
		// path that reaches here unvalidated must not be turned into an absolute
		// URL and handed to another origin.
		return ""
	}
	base, err := url.Parse(a.cfg.CallbackURL)
	if err != nil || base.Scheme == "" || base.Host == "" {
		return ""
	}
	return base.Scheme + "://" + base.Host + target
}

// landingConsumerReturnTo is the `consumer_return_to` a redirecting landing
// carries: Config.LandingReturnPath's path when it is set and safe, else the
// login's own target (v0.34.0). Every arm that cannot use the hook's answer
// falls back to the pre-v0.34.0 value, never to nothing.
func (a *Auth) landingConsumerReturnTo(target string) string {
	if a.cfg.LandingReturnPath != nil {
		if p := a.cfg.LandingReturnPath(target); isValidRedirect(p) {
			if returnTo := a.consumerReturnTo(p); returnTo != "" {
				return returnTo
			}
		}
	}
	return a.consumerReturnTo(target)
}

// appendQueryParam adds one query parameter to an absolute URL, preserving any
// the URL already carries.
func appendQueryParam(rawURL, key, value string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set(key, value)
	u.RawQuery = q.Encode()
	return u.String()
}

// SessionStatus is the JSON body of GET <mount>/session (v0.19.0).
//
// It is deliberately thin. The endpoint answers ONE question — is this browser
// still signed in — and is designed to be polled from a background tab, so it
// carries no profile, no claims and no tokens: a liveness probe that leaks
// identity is one an XSS can use as an oracle, and one nobody can cache-control
// their way out of.
type SessionStatus struct {
	// Authenticated is the answer. False is served with HTTP 401 so a caller
	// that only reads the status code is never misled by a 200.
	Authenticated bool `json:"authenticated"`

	// Sub is the OIDC subject, present only when Authenticated. It lets a client
	// notice that the session it is holding belongs to a DIFFERENT person —
	// which happens when someone signs in as another user in a second tab — and
	// reload rather than render one person's data under another's name.
	Sub string `json:"sub,omitempty"`

	// ExpiresAt is the session cookie's expiry (unix seconds). Under a
	// configured revalidation floor this SLIDES on every successful
	// revalidation, so a client must re-read it rather than compute a deadline
	// once at login.
	ExpiresAt int64 `json:"expires_at,omitempty"`

	// RevalidatedAt is when the IdP last confirmed this session (unix seconds),
	// or 0 when the floor is off or the session predates it.
	//
	// ⚠️ IT IS THE HONEST BOUND ON THIS ANSWER, and clients should read it as
	// such: liveness is only ever as fresh as the floor. A ping that arrives
	// before the floor elapses is answered from the cookie WITHOUT asking the
	// IdP, so a 200 here means "signed in as of RevalidatedAt", never "signed in
	// as of now". Nothing in a stateless design can promise the stronger claim.
	RevalidatedAt int64 `json:"revalidated_at,omitempty"`

	// ActiveOrg is the organisation of this sign-in under Config.SessionOrg
	// (v0.44.0), nil when the session is not covered. A page compares its
	// revision on focus: when it moved, the page says so or reloads.
	ActiveOrg *ActiveOrgStatus `json:"active_org,omitempty"`
}

// handleSession reports whether the browser's session is still live, running the
// same revalidation floor RequireSession does (v0.19.0).
//
// This is what a hidden tab pings so a sign-out in a SIBLING product reaches
// this one within a floor's interval, and what an SPA's 401 trap consults before
// deciding whether to navigate to login.
//
// ⛔ IT MUST NOT BE CACHED, and the header is not decoration: a liveness answer
// served from a cache is a stale answer to the only question the endpoint is
// asked, and the failure is silent in the dangerous direction — a cached
// `authenticated: true` keeps a signed-out browser looking signed in for as long
// as the cache lives, which is precisely the divergence this closes.
func (a *Auth) handleSession(w http.ResponseWriter, r *http.Request) {
	w.Header().Set(headerCacheControl, cacheControlNoStore)

	payload, err := a.readSession(r)
	if err == nil {
		payload, err = a.maybeRevalidate(w, r, payload)
	}
	if err == nil {
		// v0.44.0: a page asks here on focus whether the organisation moved.
		// It is a GET, so the copy is brought to the read age, never judged.
		var verdict sessionOrgVerdict
		payload, verdict = a.enforceSessionOrg(w, r, payload, false)
		switch verdict {
		case sessionOrgAnswered:
			return
		case sessionOrgEnded, sessionOrgAnonymous:
			err = ErrSessionRevoked
		case sessionOrgServe:
		}
	}
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, SessionStatus{Authenticated: false})
		return
	}

	writeJSON(w, http.StatusOK, SessionStatus{
		Authenticated: true,
		Sub:           payload.Sub,
		ExpiresAt:     payload.Exp,
		RevalidatedAt: payload.LastValidated,
		ActiveOrg:     activeOrgStatus(payload),
	})
}

// handleLogout clears the session and redirects to Keycloak's end-session endpoint.
func (a *Auth) handleLogout(w http.ResponseWriter, r *http.Request) {
	// Try to read session for ID token hint before clearing.
	var idTokenHint string
	if payload, err := readSessionCookie(r, a.sessionKey, a.cfg.CookieName); err == nil {
		idTokenHint = payload.IDToken
		a.logger.Info("logout",
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeySub, payload.Sub),
			slog.String(logKeyClientIP, clientIP(r)),
		)
	} else {
		a.logger.Info("logout (no session)",
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyClientIP, clientIP(r)),
		)
	}

	clearSessionCookie(w, a.cfg.CookieName, a.cfg.CookiePath, a.cfg.secureCookie())

	// Redirect to Keycloak end-session endpoint if available (federated logout).
	if a.provider.endSessionURL != "" {
		logoutURL := buildLogoutURL(a.provider.endSessionURL, a.cfg.ClientID, idTokenHint, a.cfg.LogoutRedirect)
		http.Redirect(w, r, logoutURL, http.StatusFound)
		return
	}

	// Fallback: local logout only.
	http.Redirect(w, r, a.cfg.LogoutRedirect, http.StatusFound)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// parseStateCookie splits "state|redirect" into components.
func parseStateCookie(value string) (state, redirect string) {
	_, value = splitFlowStart(value) // v0.37.0: a per-flow value leads with its start time
	parts := strings.SplitN(value, stateCookieDelimiter, 2)
	state = parts[0]
	if len(parts) > 1 {
		redirect = parts[1]
	}
	return
}

// isValidRedirect reports whether redirect is a same-origin PATH that is safe to
// place in a Location header: it begins with exactly one "/", the next byte is
// neither "/" nor "\", and it carries no scheme, authority, backslash,
// whitespace or control character.
//
// ⚠️ CHARACTER RULES, NOT ONLY SHAPE RULES (go-vai-oidc#30). Browsers strip ASCII
// tab, LF and CR while parsing a URL (WHATWG URL §4.4), so "/\t/host" has no "//"
// prefix to catch yet resolves to "//host" — an open redirect after login. Every
// byte <= 0x20, DEL, and every Unicode control or space rune is therefore
// refused anywhere in the value; so is every backslash (browsers read "\" as "/"
// in special schemes).
//
// ⚠️ PERCENT-ENCODING IS NOT DECODED HERE, ON PURPOSE. The login handler reads the
// value through r.URL.Query().Get, which has ALREADY decoded one layer
// (?redirect=%2F%09%2Fhost arrives as "/\t/host" and is refused above), and the
// value is then placed in a Location header verbatim, never decoded again — so a
// literal "%09" or "%2F" is a path segment to the browser, not a tab or slash.
// A consumer that percent-decodes the value itself must re-validate the result.
func isValidRedirect(redirect string) bool {
	if redirect == "" || redirect[0] != '/' {
		return false
	}
	if len(redirect) > 1 && (redirect[1] == '/' || redirect[1] == '\\') {
		return false
	}
	for _, r := range redirect {
		if r == '\\' || r == utf8.RuneError || unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	if strings.Contains(redirect, "://") {
		return false
	}
	// Belt and braces: what net/url makes of it must be a bare path.
	u, err := url.Parse(redirect)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || u.Opaque != "" {
		return false
	}
	// EscapedPath, not Path: Path is percent-DECODED, and the value is never
	// decoded on its way to the browser (see above).
	p := u.EscapedPath()
	return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//")
}

// buildLogoutURL constructs the Keycloak RP-Initiated Logout URL.
//
// ⚠️ client_id IS SENT ON EVERY LOGOUT, NOT ONLY WHEN THE HINT IS MISSING
// (v0.23.2). Without a session cookie there is no id_token_hint, and with
// neither a hint nor a client_id the provider cannot tell whose post-logout
// list to validate post_logout_redirect_uri against: Keycloak answers HTTP 400
// and the SSO session stays standing — the next "Sign in" silently returns the
// same account (measured on styx: 400 without client_id, 302 with it).
// RP-Initiated Logout 1.0 §2 defines client_id for exactly this case and
// permits it beside a hint, where the OP checks it against the hint's `aud` —
// which this client's own ID token always satisfies. Sending it always is one
// branch fewer than sending it conditionally and cannot be wrong in either arm.
// The redirect is still validated by the provider against the client's
// registered list; client_id only names which list.
func buildLogoutURL(endSessionURL, clientID, idTokenHint, postLogoutRedirect string) string {
	u, err := url.Parse(endSessionURL)
	if err != nil {
		return postLogoutRedirect
	}
	q := u.Query()
	if clientID != "" {
		q.Set("client_id", clientID)
	}
	if idTokenHint != "" {
		q.Set("id_token_hint", idTokenHint)
	}
	if postLogoutRedirect != "" {
		q.Set("post_logout_redirect_uri", postLogoutRedirect)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// wantsBrowser returns true if the request likely comes from a browser (Accept: text/html).
func wantsBrowser(r *http.Request) bool {
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

// writeJSON writes a JSON response with the given status code.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// clientIP extracts the client IP from the request (X-Real-IP, X-Forwarded-For, or RemoteAddr).
func clientIP(r *http.Request) string {
	if ip := r.Header.Get("X-Real-IP"); ip != "" {
		return ip
	}
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		if i := strings.IndexByte(fwd, ','); i > 0 {
			return strings.TrimSpace(fwd[:i])
		}
		return fwd
	}
	return r.RemoteAddr
}

// unwrapReason extracts the innermost error message for log output.
func unwrapReason(err error) string {
	for {
		inner := errors.Unwrap(err)
		if inner == nil {
			return err.Error()
		}
		err = inner
	}
}
