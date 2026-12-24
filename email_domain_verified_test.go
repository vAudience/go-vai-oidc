package vaioidc

// v0.43.0: the domain gate requires email_verified by default. A domain match on
// an unverified address is not an identity check (a tenant admin of a brokered
// multi-tenant IdP can set any address), so RequireEmailDomain alone now implies
// RequireEmailVerified, and only the named AllowUnverifiedEmailDomain opts out.
//
// The end-to-end cases run a signed ID token through the callback and then the
// staff middleware with the SHIPPED default: only RequireEmailDomain is set.

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	verifiedTestLocalPart = "staff@"
	verifiedTestPath      = "/admin"
	lookAlikePrefix       = "evil"
	subDomainPrefix       = "x."
	suffixDomain          = ".example"
)

// claimsFor is claims() with a chosen address.
func claimsFor(email string, verified any, roles ...any) map[string]any {
	c := claims(verified, roles...)
	c["email"] = email
	return c
}

func TestDomainGate_DefaultRequiresVerified_EndToEnd(t *testing.T) {
	inDomain := verifiedTestLocalPart + StaffDomainVAudience
	for name, tc := range map[string]struct {
		claims map[string]any
		opt    func(*Config)
		// loginReason is the refusal reason the callback logs; "" means the
		// login must succeed and mint a session.
		loginReason string
		// gate is the staff middleware's answer for an admitted login.
		gate int
	}{
		"unverified in-domain with a staff role: login refused": {
			claims: claimsFor(inDomain, false, RealmRoleObolSystemAdmin), opt: noConfigChange,
			loginReason: logReasonEmailUnverified,
		},
		"verified claim absent: login refused": {
			claims: claimsFor(inDomain, nil, RealmRoleObolSystemAdmin), opt: noConfigChange,
			loginReason: logReasonEmailUnverified,
		},
		"verified in-domain without a role: login ok, staff gate 403": {
			claims: claimsFor(inDomain, true, "offline_access"), opt: noConfigChange,
			gate: http.StatusForbidden,
		},
		"verified look-alike domain with a staff role: login refused": {
			claims:      claimsFor(verifiedTestLocalPart+lookAlikePrefix+StaffDomainVAudience, true, RealmRoleObolSystemAdmin),
			opt:         noConfigChange,
			loginReason: logReasonEmailDomainMismatch,
		},
		"verified sub-domain with a staff role: login refused": {
			claims:      claimsFor(verifiedTestLocalPart+subDomainPrefix+StaffDomainVAudience, true, RealmRoleObolSystemAdmin),
			opt:         noConfigChange,
			loginReason: logReasonEmailDomainMismatch,
		},
		"verified domain-as-prefix with a staff role: login refused": {
			claims:      claimsFor(verifiedTestLocalPart+StaffDomainVAudience+suffixDomain, true, RealmRoleObolSystemAdmin),
			opt:         noConfigChange,
			loginReason: logReasonEmailDomainMismatch,
		},
		"verified second @ with a staff role: login refused": {
			claims:      claimsFor("a@b@"+StaffDomainVAudience, true, RealmRoleObolSystemAdmin),
			opt:         noConfigChange,
			loginReason: logReasonEmailDomainMissingClaim,
		},
		"verified display-name form with a staff role: login refused": {
			claims:      claimsFor("Staff <"+inDomain+">", true, RealmRoleObolSystemAdmin),
			opt:         noConfigChange,
			loginReason: logReasonEmailDomainMissingClaim,
		},
		"verified trailing dot with a staff role: login refused": {
			claims:      claimsFor(inDomain+".", true, RealmRoleObolSystemAdmin),
			opt:         noConfigChange,
			loginReason: logReasonEmailDomainMissingClaim,
		},
		"named opt-out, unverified second @: login still refused": {
			claims:      claimsFor("a@b@"+StaffDomainVAudience, false, RealmRoleObolSystemAdmin),
			opt:         withUnverifiedDomainOptOut,
			loginReason: logReasonEmailDomainMissingClaim,
		},
		"real staff: login ok, staff gate admits": {
			claims: claimsFor(inDomain, true, RealmRoleVAIBusinessManager), opt: noConfigChange,
			gate: http.StatusTeapot,
		},
		"named opt-out, unverified in-domain: login ok, staff gate still 403": {
			claims: claimsFor(inDomain, false, RealmRoleObolSystemAdmin), opt: withUnverifiedDomainOptOut,
			gate: http.StatusForbidden,
		},
	} {
		t.Run(name, func(t *testing.T) {
			kc := newSyncKeycloak(t)
			var logs bytes.Buffer
			a := newStaffKeycloakAuth(t, kc, &logs, tc.opt)
			kc.respondWithClaims(t, tc.claims)
			rec := login(t, a)
			require.Equal(t, http.StatusFound, rec.Code)
			cookie := sessionCookieFrom(rec, syncTestCookie)

			if tc.loginReason != "" {
				assert.Nil(t, cookie, "a refused login must mint no session")
				assert.Equal(t, staffTestLogout, rec.Header().Get("Location"))
				assert.Contains(t, logs.String(), `"reason":"`+tc.loginReason+`"`)
				return
			}
			require.NotNil(t, cookie, "the login itself must succeed; the staff gate is per request")

			r := httptest.NewRequest(http.MethodGet, verifiedTestPath, nil)
			r.AddCookie(cookie)
			gateRec := httptest.NewRecorder()
			a.RequireStaff(VAIStaffPolicy())(okHandler()).ServeHTTP(gateRec, r)
			assert.Equal(t, tc.gate, gateRec.Code)
		})
	}
}

func TestConfig_DomainGateImpliesVerified(t *testing.T) {
	for name, tc := range map[string]struct {
		domain       string
		requireVer   bool
		optOut       bool
		wantVerified bool
	}{
		"no domain gate: verified stays off":       {"", false, false, false},
		"no domain gate, explicit verified: on":    {"", true, false, true},
		"domain gate alone: verified implied":      {StaffDomainVAudience, false, false, true},
		"domain gate, explicit verified: on":       {StaffDomainVAudience, true, false, true},
		"domain gate with the named opt-out: off":  {StaffDomainVAudience, false, true, false},
		"mixed-case domain gate: verified implied": {"VAudience.AI", false, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			c := minimalValidConfig(t)
			c.RequireEmailDomain = tc.domain
			c.RequireEmailVerified = tc.requireVer
			c.AllowUnverifiedEmailDomain = tc.optOut
			c.applyDefaults()
			_, err := c.validate()
			require.NoError(t, err)
			assert.Equal(t, tc.wantVerified, c.RequireEmailVerified)
		})
	}
}

func TestConfig_UnverifiedDomainOptOutRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		domain     string
		requireVer bool
		wantMsg    string
	}{
		"opt-out without a domain gate":     {"", false, errMsgAllowUnverifiedWithoutDomain},
		"opt-out with the explicit gate":    {StaffDomainVAudience, true, errMsgAllowUnverifiedWithVerified},
		"opt-out, no domain, explicit gate": {"", true, errMsgAllowUnverifiedWithoutDomain},
	} {
		t.Run(name, func(t *testing.T) {
			c := minimalValidConfig(t)
			c.RequireEmailDomain = tc.domain
			c.RequireEmailVerified = tc.requireVer
			c.AllowUnverifiedEmailDomain = true
			c.applyDefaults()
			_, err := c.validate()
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidConfig), "want ErrInvalidConfig, got %v", err)
			assert.Contains(t, err.Error(), tc.wantMsg)
		})
	}
}
