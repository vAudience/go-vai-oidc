package vaioidc

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// enforceEmailDomain — pure-function gate tests.
//
// Tests the gate without spinning a Keycloak fake. The gate runs
// AFTER claim extraction, so the unit under test takes a *User
// with the email already populated.
// ---------------------------------------------------------------------------

func TestEnforceEmailDomain_EmptyConfigSkipsCheck(t *testing.T) {
	err := enforceEmailDomain(&User{Email: "anyone@anywhere.example"}, "")
	require.NoError(t, err)
}

func TestEnforceEmailDomain_EmptyConfigAllowsMissingEmail(t *testing.T) {
	// Disabled gate must not reject users with an absent email claim.
	err := enforceEmailDomain(&User{Email: ""}, "")
	require.NoError(t, err)
}

func TestEnforceEmailDomain_NilUserRejected(t *testing.T) {
	err := enforceEmailDomain(nil, "vaudience.ai")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrEmailClaimMissing))
}

func TestEnforceEmailDomain_MatchingDomainAllowed(t *testing.T) {
	err := enforceEmailDomain(&User{Email: "alice@vaudience.ai"}, "vaudience.ai")
	require.NoError(t, err)
}

func TestEnforceEmailDomain_MismatchRejected(t *testing.T) {
	err := enforceEmailDomain(&User{Email: "eve@example.com"}, "vaudience.ai")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrEmailDomainMismatch))
	assert.False(t, errors.Is(err, ErrEmailClaimMissing))
}

func TestEnforceEmailDomain_CaseInsensitiveMatch(t *testing.T) {
	// Mixed case in both the email and (defensively) the configured
	// domain should still match. applyDefaults() is expected to
	// lowercase the config; this test pins runtime tolerance.
	err := enforceEmailDomain(&User{Email: "BOB@VAUDIENCE.AI"}, "vaudience.ai")
	require.NoError(t, err)

	err = enforceEmailDomain(&User{Email: "bob@vaudience.ai"}, "VAUDIENCE.AI")
	require.NoError(t, err)
}

func TestEnforceEmailDomain_MissingEmailRejected(t *testing.T) {
	err := enforceEmailDomain(&User{Email: ""}, "vaudience.ai")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrEmailClaimMissing))
}

func TestEnforceEmailDomain_MalformedEmailRejected(t *testing.T) {
	tests := []string{
		"no-at-sign",
		"trailing-at@",
		"@",
	}
	for _, e := range tests {
		t.Run(e, func(t *testing.T) {
			err := enforceEmailDomain(&User{Email: e}, "vaudience.ai")
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrEmailClaimMissing),
				"want ErrEmailClaimMissing, got %v", err)
		})
	}
}

// TestEnforceEmailDomain_StrictParse pins v0.43.0: the domain gate reads the
// claim with StaffPolicy's strict parse. Anything that is not exactly one bare
// addr-spec is malformed (ErrEmailClaimMissing); a parsed address in another
// domain is a mismatch.
func TestEnforceEmailDomain_StrictParse(t *testing.T) {
	const domain = "example.com"
	for name, tc := range map[string]struct {
		email string
		want  error
	}{
		"plain address":            {"alice@example.com", nil},
		"upper case":               {"ALICE@EXAMPLE.COM", nil},
		"UTF-8 local part":         {"\u00e9va@example.com", nil},
		"second @":                 {"a@b@example.com", ErrEmailClaimMissing},
		"display-name form":        {"Eve <eve@example.com>", ErrEmailClaimMissing},
		"bare angle-addr":          {"<eve@example.com>", ErrEmailClaimMissing},
		"trailing dot":             {"eve@example.com.", ErrEmailClaimMissing},
		"quoted local part with @": {`"a@b"@example.com`, ErrEmailClaimMissing},
		"comment":                  {"eve(c)@example.com", ErrEmailClaimMissing},
		"surrounding whitespace":   {" eve@example.com", ErrEmailClaimMissing},
		"empty local part":         {"@example.com", ErrEmailClaimMissing},
		"two addresses":            {"eve@evil.example, alice@example.com", ErrEmailClaimMissing},
		"look-alike domain":        {"eve@evilexample.com", ErrEmailDomainMismatch},
		"sub-domain":               {"eve@x.example.com", ErrEmailDomainMismatch},
		"domain as a prefix":       {"eve@example.com.evil", ErrEmailDomainMismatch},
		"domain literal":           {"eve@[192.0.2.1]", ErrEmailDomainMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			err := enforceEmailDomain(&User{Email: tc.email}, domain)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.ErrorIs(t, err, tc.want)
		})
	}
}

func TestEmailDomainOf_HappyPath(t *testing.T) {
	assert.Equal(t, "vaudience.ai", emailDomainOf("alice@vaudience.ai"))
	assert.Equal(t, "vaudience.ai", emailDomainOf("ALICE@VAUDIENCE.AI"))
}

func TestEmailDomainOf_EmptyOrMalformed(t *testing.T) {
	assert.Equal(t, "", emailDomainOf(""))
	assert.Equal(t, "", emailDomainOf("no-at"))
	assert.Equal(t, "", emailDomainOf("trailing@"))
}

func TestEmailDomainOf_LastAtSeparatorWins(t *testing.T) {
	// Defensive: pathological email with multiple `@` characters
	// (RFC 5321 quoted local-part). emailDomainOf splits on the LAST
	// `@`, matching how mail servers parse the address.
	assert.Equal(t, "example.com", emailDomainOf(`"a@b"@example.com`))
}

func TestDomainReason_Mapping(t *testing.T) {
	assert.Equal(t, logReasonEmailDomainMismatch, domainReason(ErrEmailDomainMismatch))
	assert.Equal(t, logReasonEmailDomainMissingClaim, domainReason(ErrEmailClaimMissing))
	// Wrapped errors must still resolve via errors.Is.
	wrapped := errors.Join(ErrEmailDomainMismatch, errors.New("extra"))
	assert.Equal(t, logReasonEmailDomainMismatch, domainReason(wrapped))
	// Unknown error falls through to .Error().
	other := errors.New("something else")
	assert.Equal(t, "something else", domainReason(other))
}

// ---------------------------------------------------------------------------
// Config-side validation tests.
// ---------------------------------------------------------------------------

func TestConfig_RequireEmailDomain_LowercasedByApplyDefaults(t *testing.T) {
	c := Config{RequireEmailDomain: "Vaudience.AI"}
	c.applyDefaults()
	assert.Equal(t, "vaudience.ai", c.RequireEmailDomain)
}

func TestConfig_RequireEmailDomain_EmptyStaysEmpty(t *testing.T) {
	c := Config{}
	c.applyDefaults()
	assert.Equal(t, "", c.RequireEmailDomain)
}

func TestConfig_RequireEmailDomain_RejectsAtSign(t *testing.T) {
	c := minimalValidConfig(t)
	c.RequireEmailDomain = "alice@vaudience.ai"
	c.applyDefaults()
	_, err := c.validate()
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrInvalidConfig))
}

func TestConfig_RequireEmailDomain_RejectsWhitespace(t *testing.T) {
	cases := []string{"vau dience.ai", "vaudience.ai\t", "\nvaudience.ai", "vaudience.ai\r"}
	for _, v := range cases {
		t.Run(v, func(t *testing.T) {
			c := minimalValidConfig(t)
			c.RequireEmailDomain = v
			c.applyDefaults()
			_, err := c.validate()
			require.Error(t, err)
			assert.True(t, errors.Is(err, ErrInvalidConfig),
				"want ErrInvalidConfig, got %v", err)
		})
	}
}

func TestConfig_RequireEmailDomain_AcceptsCleanDomain(t *testing.T) {
	c := minimalValidConfig(t)
	c.RequireEmailDomain = "vaudience.ai"
	c.applyDefaults()
	_, err := c.validate()
	require.NoError(t, err)
}

// minimalValidConfig returns a Config that passes validate() so a
// per-test mutation can isolate the field under test. KeycloakURL +
// Realm + ClientID etc. are all populated; SessionSecret is a real
// 32-byte base64 key.
func minimalValidConfig(t *testing.T) Config {
	t.Helper()
	return Config{
		KeycloakURL:   "https://kc.example.com",
		Realm:         "vaudience",
		ClientID:      "test-client",
		ClientSecret:  "test-secret",
		CallbackURL:   "https://app.example.com/auth/callback",
		SessionSecret: testSessionSecretBase64,
	}
}

// testSessionSecretBase64 is a fixed base64-encoded 32-byte key for
// tests. Generated once with `head -c 32 /dev/urandom | base64`; not
// a secret because it never leaves the test binary.
const testSessionSecretBase64 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
