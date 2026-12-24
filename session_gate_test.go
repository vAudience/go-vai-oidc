package vaioidc

// v0.43.0: sessions are re-checked against the configured identity gates when
// they are read, IssueSession runs the same gates, a resolver's answer must
// still pass them, and domains are compared with ASCII-only case folding.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	gateTestSub      = "gate-sub"
	gateTestPath     = "/x"
	gateTestRefresh  = "rt"
	gateTestForeign  = "staff@other.example"
	gateTestInterval = 5 * time.Minute
)

func gateTestInDomain() string { return verifiedTestLocalPart + StaffDomainVAudience }

// gateCookies mints a session cookie for the payload and returns the cookies a
// browser would send back.
func gateCookies(t *testing.T, a *Auth, p *sessionPayload) []*http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	require.NoError(t, setSessionCookie(rec, p, a.sessionKey, a.cfg.CookieName, a.cfg.CookiePath, false, a.logger))
	return rec.Result().Cookies()
}

func gatePayload(email string, verified bool) *sessionPayload {
	return &sessionPayload{
		Sub:           gateTestSub,
		Email:         email,
		Ev:            verified,
		Exp:           time.Now().Add(syncTestTTL).Unix(),
		LastValidated: time.Now().Unix(),
	}
}

func gateRequest(target string, cookies []*http.Cookie) *http.Request {
	r := httptest.NewRequest(http.MethodGet, target, nil)
	for _, c := range cookies {
		r.AddCookie(c)
	}
	return r
}

// renewedSession reports whether the response writes a session cookie with a value.
func renewedSession(rec *httptest.ResponseRecorder) bool {
	for _, c := range rec.Result().Cookies() {
		if c.Name == syncTestCookie && c.MaxAge >= 0 && c.Value != "" {
			return true
		}
	}
	return false
}

func TestSessionRead_AppliesTheConfiguredGates(t *testing.T) {
	for name, tc := range map[string]struct {
		payload *sessionPayload
		opt     func(*Config)
		admit   bool
	}{
		"verified in-domain: served":                      {gatePayload(gateTestInDomain(), true), noConfigChange, true},
		"unverified in-domain (minted under the opt-out)": {gatePayload(gateTestInDomain(), false), noConfigChange, false},
		"verified foreign domain (gate added later)":      {gatePayload(gateTestForeign, true), noConfigChange, false},
		"verified malformed address":                      {gatePayload("a@b@"+StaffDomainVAudience, true), noConfigChange, false},
		"verified look-alike via U+0130":                  {gatePayload("staff@vaud\u0130ence.ai", true), noConfigChange, false},
		"opt-out: unverified in-domain is served":         {gatePayload(gateTestInDomain(), false), withUnverifiedDomainOptOut, true},
		"opt-out: foreign domain is still refused":        {gatePayload(gateTestForeign, false), withUnverifiedDomainOptOut, false},
	} {
		t.Run(name, func(t *testing.T) {
			kc := newSyncKeycloak(t)
			var logs bytes.Buffer
			a := newStaffKeycloakAuth(t, kc, &logs, tc.opt)
			cookies := gateCookies(t, a, tc.payload)

			_, err := a.readSession(gateRequest(gateTestPath, cookies))
			if tc.admit {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrSessionInvalid)
			}

			// RequireSession: the API answer is 401, never the handler.
			rec := httptest.NewRecorder()
			a.RequireSession()(okHandler()).ServeHTTP(rec, gateRequest(gateTestPath, cookies))
			if tc.admit {
				assert.Equal(t, http.StatusTeapot, rec.Code)
			} else {
				assert.Equal(t, http.StatusUnauthorized, rec.Code)
			}

			// OptionalSession: a refused session is an anonymous request.
			var seen *User
			rec = httptest.NewRecorder()
			a.OptionalSession()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen = UserFromContext(r.Context())
				w.WriteHeader(http.StatusTeapot)
			})).ServeHTTP(rec, gateRequest(gateTestPath, cookies))
			assert.Equal(t, tc.admit, seen != nil)

			// The session endpoint.
			rec = httptest.NewRecorder()
			a.handleSession(rec, gateRequest(gateTestPath, cookies))
			var status SessionStatus
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &status))
			assert.Equal(t, tc.admit, status.Authenticated)

			// currentSession (UpdateSession, AccessToken) reads through the gate too.
			_, err = a.currentSession(gateRequest(gateTestPath, cookies))
			assert.Equal(t, tc.admit, err == nil)
		})
	}
}

func TestSessionRead_RevalidationRunsOnTheCheckedSession(t *testing.T) {
	kc := newSyncKeycloak(t)
	var logs bytes.Buffer
	a := newStaffKeycloakAuth(t, kc, &logs, func(c *Config) {
		c.RetainTokens = true
		c.RevalidateInterval = gateTestInterval
	})
	kc.respondRefresh(t, gateTestSub, nil)
	for name, tc := range map[string]struct {
		verified bool
		renewed  bool
	}{
		"unverified, due for revalidation: refused":           {false, false},
		"verified, due for revalidation: refreshed (control)": {true, true},
	} {
		t.Run(name, func(t *testing.T) {
			p := gatePayload(gateTestInDomain(), tc.verified)
			p.RefreshToken = gateTestRefresh
			p.LastValidated = time.Now().Add(-time.Hour).Unix()
			p.Exp = time.Now().Add(time.Minute).Unix()
			rec := httptest.NewRecorder()
			a.RequireSession()(okHandler()).ServeHTTP(rec, gateRequest(gateTestPath, gateCookies(t, a, p)))
			assert.Equal(t, tc.renewed, renewedSession(rec))
			if tc.renewed {
				assert.Equal(t, http.StatusTeapot, rec.Code)
				return
			}
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
		})
	}
}

func TestSessionRead_SyncNeitherStartsNorExtendsARefusedSession(t *testing.T) {
	for name, tc := range map[string]struct {
		verified bool
		want     SessionSyncResult
	}{
		"unverified in-domain: no session to reconcile": {false, SessionSyncNoSession},
		"verified in-domain: unchanged (control)":       {true, SessionSyncUnchanged},
	} {
		t.Run(name, func(t *testing.T) {
			kc := newSyncKeycloak(t)
			var logs bytes.Buffer
			a := newStaffKeycloakAuth(t, kc, &logs, func(c *Config) { c.SessionSyncEnabled = true })
			kc.respondWithIdentity(t, gateTestSub, syncTestSidOne)
			p := gatePayload(gateTestInDomain(), tc.verified)
			p.Sid = syncTestSidOne

			r := gateRequest(testCallback+"?"+queryParamState+"="+syncTestState+"&"+queryParamCode+"=abc", gateCookies(t, a, p))
			r.AddCookie(&http.Cookie{Name: cookieOIDCState, Value: syncTestState})
			r.AddCookie(&http.Cookie{Name: cookiePKCEVerifier, Value: syncTestVerifier})
			r.AddCookie(&http.Cookie{Name: cookieOIDCSync, Value: cookieSyncMarkerValue})
			rec := httptest.NewRecorder()
			a.handleCallback(rec, r)
			assert.Equal(t, string(tc.want), resultOf(t, rec))
			assert.Equal(t, tc.verified, renewedSession(rec), "only a session that passes the gates is re-anchored")
		})
	}
}

func TestIssueSession_RunsTheIdentityGates(t *testing.T) {
	for name, tc := range map[string]struct {
		user *User
		want error
	}{
		"foreign domain":        {&User{Sub: gateTestSub, Email: gateTestForeign, EmailVerified: true}, ErrEmailDomainMismatch},
		"unverified in-domain":  {&User{Sub: gateTestSub, Email: gateTestInDomain()}, ErrEmailNotVerified},
		"malformed in-domain":   {&User{Sub: gateTestSub, Email: "a@b@" + StaffDomainVAudience, EmailVerified: true}, ErrEmailClaimMissing},
		"verified in-domain ok": {&User{Sub: gateTestSub, Email: gateTestInDomain(), EmailVerified: true}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			kc := newSyncKeycloak(t)
			var logs bytes.Buffer
			a := newStaffKeycloakAuth(t, kc, &logs)
			rec := httptest.NewRecorder()
			err := a.IssueSession(rec, httptest.NewRequest(http.MethodPost, gateTestPath, nil), tc.user, "")
			if tc.want == nil {
				require.NoError(t, err)
				assert.True(t, renewedSession(rec))
				return
			}
			require.ErrorIs(t, err, tc.want)
			assert.False(t, renewedSession(rec), "a refused identity mints no session")
		})
	}
}

func TestCallback_ResolverAnswerMustStillPassTheGates(t *testing.T) {
	for name, tc := range map[string]struct {
		resolve func(context.Context, *User) (*User, error)
		admit   bool
	}{
		"resolver keeps the identity": {func(_ context.Context, u *User) (*User, error) { return u, nil }, true},
		"resolver drops EmailVerified": {func(_ context.Context, u *User) (*User, error) {
			return &User{Sub: u.Sub, Email: u.Email}, nil
		}, false},
		"resolver rewrites Email to a foreign domain": {func(_ context.Context, u *User) (*User, error) {
			c := *u
			c.Email = gateTestForeign
			return &c, nil
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			kc := newSyncKeycloak(t)
			var logs bytes.Buffer
			a := newStaffKeycloakAuth(t, kc, &logs, func(c *Config) { c.UserResolver = tc.resolve })
			kc.respondWithClaims(t, claimsFor(gateTestInDomain(), true, RealmRoleObolSystemAdmin))
			rec := login(t, a)
			if tc.admit {
				assert.NotNil(t, sessionCookieFrom(rec, syncTestCookie))
				return
			}
			assert.Nil(t, sessionCookieFrom(rec, syncTestCookie))
			assert.Contains(t, logs.String(), `"reason":"`+logReasonResolverFailsGate+`"`)
		})
	}
}

func TestDomainCompare_FoldsASCIIOnly(t *testing.T) {
	look := map[string]string{
		"U+0130 inside":           "staff@vaud\u0130ence.ai",
		"U+0130 in the TLD":       "staff@vaudience.a\u0130",
		"U+0130 upper-case form":  "staff@VAUD\u0130ENCE.AI",
		"U+017F long s":           "staff@te\u017ft.example",
		"U+212A Kelvin sign":      "staff@\u212Aorp.example",
		"U+0131 dotless i":        "staff@vaud\u0131ence.ai",
		"Cyrillic a (homoglyph)":  "staff@v\u0430udience.ai",
		"ideographic full stop":   "staff@vaudience\u3002ai",
		"zero-width space at end": "staff@vaudience.ai\u200b",
	}
	targets := map[string]string{
		"U+017F long s":      "test.example",
		"U+212A Kelvin sign": "korp.example",
	}
	for name, email := range look {
		t.Run(name, func(t *testing.T) {
			want := StaffDomainVAudience
			if d, ok := targets[name]; ok {
				want = d
			}
			assert.Error(t, enforceEmailDomain(&User{Email: email}, want), "domain gate")
			policy := StaffPolicy{Domain: want, Roles: []string{RealmRoleObolSystemAdmin}}
			u := &User{Email: email, EmailVerified: true, RealmRoles: []string{RealmRoleObolSystemAdmin}}
			assert.Error(t, policy.Check(u), "staff policy")
			if want == StaffDomainVAudience {
				assert.Error(t, VAIStaffPolicy().Check(u), "VAIStaffPolicy")
			}
		})
	}
	// Controls: ASCII case still folds; a non-ASCII configured domain matches
	// itself byte for byte (ASCII case folded), and not its punycode or a
	// Unicode-case variant.
	assert.NoError(t, enforceEmailDomain(&User{Email: "STAFF@VAUDIENCE.AI"}, StaffDomainVAudience))
	assert.NoError(t, enforceEmailDomain(&User{Email: "staff@b\u00fccher.EXAMPLE"}, "b\u00fccher.example"))
	assert.Error(t, enforceEmailDomain(&User{Email: "staff@B\u00dcCHER.example"}, "b\u00fccher.example"))
	assert.Error(t, enforceEmailDomain(&User{Email: "staff@xn--bcher-kva.example"}, "b\u00fccher.example"))
	assert.True(t, errors.Is(enforceEmailDomain(&User{Email: look["U+0130 inside"]}, StaffDomainVAudience), ErrEmailDomainMismatch))
}

func TestNew_LogsWhenTheVerifiedGateIsImplied(t *testing.T) {
	for name, tc := range map[string]struct {
		opt  func(*Config)
		want bool
	}{
		"implied by the domain gate": {noConfigChange, true},
		"set explicitly":             {withRequireEmailVerified, false},
		"named opt-out":              {withUnverifiedDomainOptOut, false},
	} {
		t.Run(name, func(t *testing.T) {
			kc := newSyncKeycloak(t)
			var logs bytes.Buffer
			newStaffKeycloakAuth(t, kc, &logs, tc.opt)
			assert.Equal(t, tc.want, bytes.Contains(logs.Bytes(), []byte(logMsgVerifiedImplied)))
			if tc.want {
				assert.Contains(t, logs.String(), `"`+logKeyOptOut+`":"`+optOutFieldName+`"`)
			}
		})
	}
}

func TestSessionRead_SyncStartAndBlockedReportTreatARefusedSessionAsNone(t *testing.T) {
	for name, tc := range map[string]struct {
		verified bool
		start    SessionSyncResult // "" = the start redirects to the IdP
		logged   bool
	}{
		"unverified in-domain: nothing to reconcile, nothing logged":   {false, SessionSyncNoSession, false},
		"verified in-domain: the round trip starts, blocked is logged": {true, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			kc := newSyncKeycloak(t)
			var logs bytes.Buffer
			a := newStaffKeycloakAuth(t, kc, &logs, func(c *Config) { c.SessionSyncEnabled = true })
			cookies := gateCookies(t, a, gatePayload(gateTestInDomain(), tc.verified))

			rec := httptest.NewRecorder()
			a.handleSessionSync(rec, gateRequest(pathSessionSync, cookies))
			if tc.start != "" {
				assert.Equal(t, string(tc.start), resultOf(t, rec))
			} else {
				assert.Equal(t, http.StatusFound, rec.Code, "a passing session starts the prompt=none round trip")
			}

			logs.Reset()
			rec = httptest.NewRecorder()
			a.handleSessionSyncBlocked(rec, gateRequest(pathSessionSyncBlocked, cookies))
			assert.Equal(t, http.StatusNoContent, rec.Code)
			assert.Equal(t, tc.logged, bytes.Contains(logs.Bytes(), []byte(logMsgSyncBlocked)))
		})
	}
}

func TestDomainCompare_ASCIIFoldCoversTheWholeAlphabet(t *testing.T) {
	const upper, lower = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"
	assert.Equal(t, lower, asciiLower(upper))
	assert.NoError(t, enforceEmailDomain(&User{Email: "staff@" + upper + ".EXAMPLE"}, lower+".example"))
	assert.Equal(t, "@[`{", asciiLower("@[`{"), "the bytes either side of A-Z are not letters")
}
