package vaioidc

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// sessionPayload is the encrypted cookie content.
// The IDToken field stores the raw JWT for Keycloak RP-Initiated Logout (id_token_hint).
// Trade-off: adds ~1KB to cookie size but enables seamless federated logout without a
// Keycloak confirmation page. The token is protected by AES-256-GCM encryption — if the
// session key is compromised, the JWT is exposed, but so is the entire session.
type sessionPayload struct {
	Sub     string            `json:"sub"`
	Email   string            `json:"email"`
	Ev      bool              `json:"ev,omitempty"` // email_verified claim (v0.24.0; absent on older cookies = false, fail-closed)
	Name    string            `json:"name"`
	OrgID   string            `json:"oid,omitempty"` // active organization ID (resolved by UserResolver)
	Mbs     []Membership      `json:"mbs,omitempty"` // full org membership set (v0.14.0; for multi-org pickers)
	Claims  map[string]string `json:"clm,omitempty"` // extra claims from ExtraClaims config
	Rls     []string          `json:"rls,omitempty"` // Keycloak realm roles (v0.15.0; first-class, no ExtraClaims entry needed)
	Sid     string            `json:"sid,omitempty"` // Keycloak SSO session id (v0.20.0; the sign-in this session was minted from)
	IDToken string            `json:"idt"`           // raw ID token for Keycloak logout hint
	Exp     int64             `json:"exp"`           // unix timestamp

	// Token retention (v0.12.0). Populated only when
	// Config.RetainTokens is true; empty otherwise. AccessToken is the raw
	// Keycloak access token forwardable to downstream APIs; RefreshToken
	// renews it; AccessTokenExp is the access token's own expiry (unix), which
	// is independent of and shorter than the session Exp above.
	AccessToken    string `json:"at,omitempty"`
	RefreshToken   string `json:"rt,omitempty"`
	AccessTokenExp int64  `json:"ate,omitempty"`

	// LastValidated (v0.19.0) is the unix time of the most recent SUCCESSFUL
	// refresh_token grant against the IdP — the anchor the revalidation floor is
	// measured from. It is the session's own record of "when did we last have
	// the IdP's word for this", which is a different question from Exp ("when
	// does this cookie stop being accepted") and from AccessTokenExp ("when does
	// the forwarded bearer stop working").
	//
	// ⚠️ ZERO IS NOT "NEVER VALIDATED", IT IS "NOT RECORDED": every session
	// issued before v0.19.0 carries zero, and so does every session issued by
	// IssueSession. maybeRevalidate therefore derives the anchor from the
	// session's issue time (Exp minus SessionTTL) rather than treating zero as
	// the epoch — which would make every pre-existing session revalidate on its
	// very next request, turning a library upgrade into a fleet-wide refresh
	// storm.
	LastValidated int64 `json:"lv,omitempty"`

	// ResolveRetryAt (v0.30.0, go-vai-oidc#19) is the unix time at which a
	// re-resolution that SOFT-FAILED is next retried — the resolver only, never
	// the IdP. Zero, and absent on the wire, means no retry is pending, which is
	// what every older cookie decodes as.
	//
	// ⛔ IT EXISTS BECAUSE ONE ANCHOR CANNOT CARRY TWO RETRIES. Before v0.30.0 a
	// resolver error backed off LastValidated, so the retry 30 s later re-ran the
	// WHOLE path: a Keycloak refresh grant first, then the resolver. An outage
	// of the identity backend therefore made every live session hit the IdP
	// every 30 s instead of every RevalidateInterval — 10× the IdP load, caused
	// by a different service. The IdP had already said "signed in"; that answer
	// is recorded in LastValidated, and only the resolver's retry lives here.
	ResolveRetryAt int64 `json:"rra,omitempty"`

	// Src (v0.22.0) records HOW the session was minted. Empty — and absent on
	// the wire — means the browser Authorization Code flow, which is also what
	// every session minted before v0.22.0 decodes as, so an old cookie behaves
	// exactly as it did. sessionSourceGrant means IssueSession: the credential
	// exchange happened SERVER-SIDE (ROPC / inline login), so this browser never
	// received a provider SSO cookie for it.
	//
	// ⛔ THAT IS WHY SESSION SYNC MUST KNOW. A `prompt=none` answer of
	// `login_required` says "this browser holds no provider session" — which,
	// for a grant-minted session, was true from the first second and is not a
	// verdict about the session at all. Without this field sync read it as
	// `signed_out` and cleared every inline-login session on its first tick.
	Src string `json:"src,omitempty"`

	// Aut (v0.28.0) is the ID token's `auth_time` in unix seconds — when the
	// person last authenticated at the IdP. Zero, and absent on the wire, means
	// unknown, which is what every session minted before v0.28.0 decodes as.
	//
	// ⛔ fromUser DOES NOT WRITE IT. It is written only where an authentication
	// is evidenced — the login callback (from the verified ID token),
	// IssueSession (from the caller's User), and revalidation under
	// mergeRefreshedAuthTime's never-advance rule — so neither a UserResolver's
	// answer nor an UpdateSession mutation can move it.
	Aut int64 `json:"aut,omitempty"`

	// So (v0.44.0) is the copy of the sign-in's organisation answer
	// (Config.SessionOrg). Nil — and absent on every older cookie — means the
	// session is not covered and runs as before. The organisation itself is
	// OrgID; So carries the revision and WHEN the copy was confirmed.
	So *sessionOrgCopy `json:"so,omitempty"`
}

// sessionOrgCopy is the session's copy of the sign-in's organisation answer.
type sessionOrgCopy struct {
	// Rev is the backend's revision of the choice.
	Rev int64 `json:"r,omitempty"`
	// At is when the backend last confirmed the copy, in unix milliseconds.
	// ⛔ fromUser never writes it: only an answer of the backend does.
	At int64 `json:"t,omitempty"`
	// Cu is the backend's page where the organisation is changed.
	Cu string `json:"cu,omitempty"`
}

// isGrantMinted reports whether the session was minted by IssueSession from an
// alternate grant, i.e. without the browser ever holding a provider session.
func (p *sessionPayload) isGrantMinted() bool {
	return p != nil && p.Src == sessionSourceGrant
}

// toUser converts the payload to a public User.
func (p *sessionPayload) toUser() *User {
	return &User{
		Sub:           p.Sub,
		Email:         p.Email,
		EmailVerified: p.Ev,
		Name:          p.Name,
		OrgID:         p.OrgID,
		Memberships:   p.Mbs,
		Claims:        p.Claims,
		RealmRoles:    p.Rls,
		SessionID:     p.Sid,
		AuthTime:      timeOrZero(p.Aut),
		SessionOrg:    p.sessionOrg(),
	}
}

// sessionOrg renders the copy as the public answer, or nil when not covered.
func (p *sessionPayload) sessionOrg() *SessionOrg {
	if p.So == nil {
		return nil
	}
	return &SessionOrg{OrgID: p.OrgID, Revision: p.So.Rev, ChangeURL: p.So.Cu}
}

// fromUser updates the payload's user-visible fields from a User.
// Preserves IDToken and Exp.
func (p *sessionPayload) fromUser(u *User) {
	p.Sub = u.Sub
	p.Email = u.Email
	p.Ev = u.EmailVerified
	p.Name = u.Name
	p.OrgID = u.OrgID
	p.Mbs = u.Memberships
	p.Claims = u.Claims
	p.Rls = u.RealmRoles
	p.Sid = u.SessionID
	if u.SessionOrg == nil {
		p.So = nil
		return
	}
	if p.So == nil {
		p.So = &sessionOrgCopy{}
	}
	p.So.Rev = u.SessionOrg.Revision
	p.So.Cu = u.SessionOrg.ChangeURL
}

// encryptSession serializes and encrypts a session payload.
// Returns a base64url-encoded string suitable for cookie storage.
func encryptSession(payload *sessionPayload, key []byte) (string, error) {
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return "", fmt.Errorf("marshal session: %w", ErrSessionInvalid)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("create cipher: %w", ErrSessionInvalid)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("create GCM: %w", ErrSessionInvalid)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("generate nonce: %w", ErrSessionInvalid)
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.RawURLEncoding.EncodeToString(ciphertext), nil
}

// decryptSession decrypts and deserializes a session payload.
// Returns an error wrapping ErrSessionInvalid (tampered/wrong key) or ErrSessionExpired.
func decryptSession(encoded string, key []byte) (*sessionPayload, error) {
	data, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("base64 decode: %w", ErrSessionInvalid)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create cipher: %w", ErrSessionInvalid)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", ErrSessionInvalid)
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short: %w", ErrSessionInvalid)
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", ErrSessionInvalid)
	}

	var payload sessionPayload
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return nil, fmt.Errorf("unmarshal session: %w", ErrSessionInvalid)
	}

	if time.Now().UTC().Unix() > payload.Exp {
		return nil, fmt.Errorf("expired at %d: %w", payload.Exp, ErrSessionExpired)
	}

	return &payload, nil
}

// setSessionCookie encrypts the payload and writes the session cookie(s).
//
// When the encrypted payload fits in a single cookie (≤ maxCookieValueBytes —
// the common case, byte-identical to pre-v0.13 behaviour) it writes one cookie.
// When it does not — which Config.RetainTokens can cause by storing the Keycloak
// access+refresh tokens — the payload is split across the base cookie plus
// cookieName_1..N, with the base cookie holding a "chunked:N" header so the
// reader reassembles exactly N chunks (and ignores stale higher-index remnants
// from a previously larger session). Without chunking, an oversized cookie is
// silently dropped by the browser, leaving the user in an endless login loop.
//
// logger may be nil; when non-nil a chunked write is logged at DEBUG, or at WARN
// from sessionChunkWarnAt chunks (chunkLogLevel).
func setSessionCookie(w http.ResponseWriter, payload *sessionPayload, key []byte, cookieName, cookiePath string, secure bool, logger *slog.Logger) error {
	encrypted, err := encryptSession(payload, key)
	if err != nil {
		return err
	}

	// Single-cookie fast path: the base cookie carries the payload directly.
	if len(encrypted) <= maxCookieValueBytes {
		writeSessionCookie(w, cookieName, encrypted, cookiePath, payload.Exp, secure)
		return nil
	}

	// Chunked path. The base cookie becomes a "chunked:N" header; the payload
	// lives in cookieName_1..N.
	chunks := chunkString(encrypted, maxCookieValueBytes)
	n := len(chunks)
	if n > maxSessionCookieChunks {
		return fmt.Errorf("session payload of %d bytes needs %d chunks, exceeds max %d: %w",
			len(encrypted), n, maxSessionCookieChunks, ErrSessionInvalid)
	}
	if logger != nil {
		logger.Log(context.Background(), chunkLogLevel(n), logMsgCookieLarge,
			slog.String(logKeyComponent, logComponent),
			slog.Int(logKeyCookieBytes, len(encrypted)),
			slog.Int(logKeyCookieChunks, n),
		)
	}
	writeSessionCookie(w, cookieName, chunkCountPrefix+strconv.Itoa(n), cookiePath, payload.Exp, secure)
	for i, c := range chunks {
		writeSessionCookie(w, chunkCookieName(cookieName, i+1), c, cookiePath, payload.Exp, secure)
	}
	return nil
}

// readSession reads the session cookie(s) and re-checks the stored identity
// against the configured identity gates (v0.43.0). Every path that serves a
// request from a session cookie uses it — RequireSession, OptionalSession, the
// session endpoint, revalidation (which runs on its result), session sync and
// currentSession — so a cookie minted under another configuration (the
// opt-out, an older release, a gate added later) is an invalid session here.
// A session that fails wraps
// ErrSessionInvalid; the browser signs in again and the login gates decide.
func (a *Auth) readSession(r *http.Request) (*sessionPayload, error) {
	payload, err := readSessionCookie(r, a.sessionKey, a.cfg.CookieName)
	if err != nil {
		return nil, err
	}
	if gateErr := a.identityGates(&User{Email: payload.Email, EmailVerified: payload.Ev}); gateErr != nil {
		return nil, fmt.Errorf("%s (%s): %w", errMsgSessionFailsGate, admissionReason(gateErr), ErrSessionInvalid)
	}
	return payload, nil
}

// readSessionCookie reads, reassembles, and decrypts the session cookie(s).
// Callers that serve a request use Auth.readSession, which adds the identity
// gates; only logout reads the raw cookie (for the ID-token hint).
// Returns an error wrapping ErrNoSession, ErrSessionInvalid, or ErrSessionExpired.
func readSessionCookie(r *http.Request, key []byte, cookieName string) (*sessionPayload, error) {
	base, err := r.Cookie(cookieName)
	if err != nil {
		return nil, fmt.Errorf("cookie %q: %w", cookieName, ErrNoSession)
	}

	encoded := base.Value
	// A "chunked:N" base cookie signals the payload is split across
	// cookieName_1..N. base64url never contains ':', so this is unambiguous.
	if rest, ok := strings.CutPrefix(encoded, chunkCountPrefix); ok {
		n, perr := strconv.Atoi(rest)
		if perr != nil || n < 1 || n > maxSessionCookieChunks {
			return nil, fmt.Errorf("invalid session chunk header %q: %w", encoded, ErrSessionInvalid)
		}
		var b strings.Builder
		for i := 1; i <= n; i++ {
			c, cerr := r.Cookie(chunkCookieName(cookieName, i))
			if cerr != nil {
				return nil, fmt.Errorf("missing session chunk %d/%d: %w", i, n, ErrSessionInvalid)
			}
			// Bound each chunk to what the write path could legitimately produce,
			// so reassembly allocates at most maxSessionCookieChunks*maxCookieValueBytes
			// regardless of a (non-browser) client sending oversized chunk cookies.
			if len(c.Value) > maxCookieValueBytes {
				return nil, fmt.Errorf("session chunk %d/%d exceeds max size: %w", i, n, ErrSessionInvalid)
			}
			b.WriteString(c.Value)
		}
		encoded = b.String()
	}
	return decryptSession(encoded, key)
}

// clearSessionCookie removes the session cookie and any chunk cookies.
// The secure flag must match the original cookie's Secure attribute for browsers to clear it.
func clearSessionCookie(w http.ResponseWriter, cookieName, cookiePath string, secure bool) {
	expireSessionCookie(w, cookieName, cookiePath, secure)
	// Evict any chunk cookies a prior chunked session may have written. Bounded
	// by maxSessionCookieChunks; harmless when the names don't exist client-side.
	for i := 1; i <= maxSessionCookieChunks; i++ {
		expireSessionCookie(w, chunkCookieName(cookieName, i), cookiePath, secure)
	}
}

// writeSessionCookie writes one session cookie with the standard attributes.
func writeSessionCookie(w http.ResponseWriter, name, value, cookiePath string, exp int64, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     cookiePath,
		Expires:  time.Unix(exp, 0),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// expireSessionCookie writes a deletion cookie (MaxAge=-1) for name.
func expireSessionCookie(w http.ResponseWriter, name, cookiePath string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     cookiePath,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// chunkCookieName returns the cookie name for a 1-based data-chunk index.
func chunkCookieName(base string, i int) string {
	return base + sessionChunkNameSep + strconv.Itoa(i)
}

// chunkString splits s into substrings of at most size bytes each. s is always
// base64url (single-byte runes), so byte-slicing never splits a multibyte rune.
func chunkString(s string, size int) []string {
	var out []string
	for len(s) > size {
		out = append(out, s[:size])
		s = s[size:]
	}
	return append(out, s)
}

// setOIDCCookie writes a short-lived cookie for OIDC state/verifier parameters.
func setOIDCCookie(w http.ResponseWriter, name, value, path string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     path,
		MaxAge:   oidcCookieMaxAge,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// clearOIDCCookie removes an OIDC state/verifier cookie.
func clearOIDCCookie(w http.ResponseWriter, name, path string, secure bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     path,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// chunkLogLevel is the level a chunked session write is logged at: DEBUG for the
// ordinary case, WARN once the session nears maxSessionCookieChunks.
func chunkLogLevel(chunks int) slog.Level {
	if chunks >= sessionChunkWarnAt {
		return slog.LevelWarn
	}
	return slog.LevelDebug
}
