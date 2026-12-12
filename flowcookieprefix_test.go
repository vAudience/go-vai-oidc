package vaioidc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Config.FlowCookiePrefix (v0.41.0, go-vai-oidc#40): two brokers on one origin
// must not share, read or evict each other's flow cookies.

const (
	prefixTestPath  = "/definitions"
	prefixTestLogin = prefixTestPath + "/auth/login"
)

// browserJar is a browser's cookie store keyed by (name, Path), the way a real
// one is: a cookie is sent only to URLs under its Path, and a Set-Cookie
// replaces or deletes only the cookie with the same name AND Path.
type browserJar struct{ cookies map[[2]string]*http.Cookie }

func newBrowserJar() *browserJar { return &browserJar{cookies: map[[2]string]*http.Cookie{}} }

func (j *browserJar) apply(rec *httptest.ResponseRecorder) {
	for _, c := range rec.Result().Cookies() {
		k := [2]string{c.Name, c.Path}
		if c.MaxAge < 0 {
			delete(j.cookies, k)
			continue
		}
		j.cookies[k] = c
	}
}

func (j *browserJar) attach(r *http.Request) {
	for _, c := range j.cookies {
		if c.Path == "/" || r.URL.Path == c.Path || strings.HasPrefix(r.URL.Path, c.Path+"/") {
			r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
		}
	}
}

// names returns the stored cookie names that start with prefix.
func (j *browserJar) count(prefix string) int {
	n := 0
	for k := range j.cookies {
		if strings.HasPrefix(k[0], prefix) {
			n++
		}
	}
	return n
}

func newPrefixAuth(t *testing.T, mutate func(*Config)) *Auth {
	t.Helper()
	return newPrefixAuthKC(t, newSyncKeycloak(t), mutate)
}

func newPrefixAuthKC(t *testing.T, kc *syncKeycloak, mutate func(*Config)) *Auth {
	t.Helper()
	cfg := Config{
		KeycloakURL:        kc.srv.URL,
		Realm:              testRealm,
		ClientID:           testClientID,
		ClientSecret:       "irrelevant",
		CallbackURL:        kc.srv.URL + testCallback,
		SessionSecret:      base64.StdEncoding.EncodeToString(bytes32()),
		CookieName:         syncTestCookie,
		SessionTTL:         syncTestTTL,
		SessionSyncEnabled: true,
		Logger:             slog.New(slog.NewTextHandler(io.Discard, nil)),
		InsecureCookie:     true,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	a, err := New(context.Background(), cfg)
	require.NoError(t, err)
	return a
}

// Unset keeps every name byte-for-byte as before v0.41.0, with and without the
// `__Host-` option.
func TestFlowCookiePrefix_UnsetKeepsNamesByteForByte(t *testing.T) {
	a := newPrefixAuth(t, nil)
	want := map[string]string{
		cookieOIDCState:    "vai_oidc_state",
		cookiePKCEVerifier: "vai_pkce_verifier",
		cookieOIDCSync:     "vai_oidc_sync",
		cookieOIDCMaxAge:   "vai_oidc_max_age",
		cookieOIDCKCAction: "vai_oidc_kc_action",
	}
	for base, lit := range want {
		assert.Equal(t, lit, a.cfg.flowCookieName(base))
		assert.Equal(t, lit+"_0123456789ab", a.cfg.flowCookie(base, "_0123456789ab"))
	}

	host := newPrefixAuth(t, func(c *Config) { c.InsecureCookie = false; c.CookieHostPrefix = true })
	for base, lit := range want {
		assert.Equal(t, "__Host-"+lit, host.cfg.flowCookieName(base))
	}

	// And on the wire: a login with max_age + kc_action, and a sync.
	rec := httptest.NewRecorder()
	a.handleLogin(rec, httptest.NewRequest(http.MethodGet, testLoginPathForStepUp+"?max_age=60&kc_action=UPDATE_PASSWORD", nil))
	flow := flowSuffix(stateOf(t, rec))
	var got []string
	for _, c := range rec.Result().Cookies() {
		got = append(got, c.Name)
	}
	assert.ElementsMatch(t, []string{
		"vai_oidc_state" + flow, "vai_pkce_verifier" + flow, "vai_oidc_max_age" + flow, "vai_oidc_kc_action" + flow,
	}, got)

	sr := httptest.NewRequest(http.MethodGet, "/session/sync", nil)
	seedSession(t, a, sr, "u", "s")
	srec := httptest.NewRecorder()
	a.handleSessionSync(srec, sr)
	sflow := flowSuffix(stateOf(t, srec))
	got = nil
	for _, c := range srec.Result().Cookies() {
		got = append(got, c.Name)
	}
	assert.ElementsMatch(t, []string{"vai_oidc_state" + sflow, "vai_pkce_verifier" + sflow, "vai_oidc_sync" + sflow}, got)
}

// EVERY flow cookie a broker writes carries the prefix: state, verifier,
// max_age, kc_action (login) and sync marker (session sync); under
// CookieHostPrefix the `__Host-` goes first.
func TestFlowCookiePrefix_PrefixesEveryFlowCookie(t *testing.T) {
	for _, hostPrefix := range []bool{false, true} {
		a := newPrefixAuth(t, func(c *Config) {
			c.FlowCookiePrefix = "defs_"
			if hostPrefix {
				c.InsecureCookie = false
				c.CookieHostPrefix = true
			}
		})
		lead := "defs_"
		if hostPrefix {
			lead = "__Host-defs_"
		}
		rec := httptest.NewRecorder()
		a.handleLogin(rec, httptest.NewRequest(http.MethodGet, testLoginPathForStepUp+"?max_age=60&kc_action=UPDATE_PASSWORD", nil))
		flow := flowSuffix(stateOf(t, rec))
		var got []string
		for _, c := range rec.Result().Cookies() {
			got = append(got, c.Name)
		}
		assert.ElementsMatch(t, []string{
			lead + "vai_oidc_state" + flow, lead + "vai_pkce_verifier" + flow,
			lead + "vai_oidc_max_age" + flow, lead + "vai_oidc_kc_action" + flow,
		}, got, "hostPrefix=%t", hostPrefix)

		sr := httptest.NewRequest(http.MethodGet, "/session/sync", nil)
		seedSession(t, a, sr, "u", "s")
		srec := httptest.NewRecorder()
		a.handleSessionSync(srec, sr)
		sflow := flowSuffix(stateOf(t, srec))
		got = nil
		for _, c := range srec.Result().Cookies() {
			got = append(got, c.Name)
		}
		assert.ElementsMatch(t, []string{
			lead + "vai_oidc_state" + sflow, lead + "vai_pkce_verifier" + sflow, lead + "vai_oidc_sync" + sflow,
		}, got, "hostPrefix=%t", hostPrefix)

		// clearFlowCookies removes exactly the five prefixed names.
		clr := httptest.NewRecorder()
		a.clearFlowCookies(clr, flow)
		got = nil
		for _, c := range clr.Result().Cookies() {
			got = append(got, c.Name)
			assert.Negative(t, c.MaxAge)
		}
		assert.ElementsMatch(t, []string{
			lead + "vai_oidc_state" + flow, lead + "vai_pkce_verifier" + flow, lead + "vai_oidc_max_age" + flow,
			lead + "vai_oidc_sync" + flow, lead + "vai_oidc_kc_action" + flow,
		}, got)
	}
}

// The reason the field exists. Broker P lives at Path=/ (prefix "portal_"),
// broker D at Path=/definitions (prefix "defs_"), both on one origin. Every
// request to /definitions/* carries BOTH brokers' cookies. Starting more flows
// than the cap in either broker evicts only that broker's own oldest flows.
func TestFlowCookiePrefix_TwoBrokersOneOriginNeverEvictEachOther(t *testing.T) {
	portal := newPrefixAuth(t, func(c *Config) { c.FlowCookiePrefix = "portal_" })
	defs := newPrefixAuth(t, func(c *Config) { c.FlowCookiePrefix = "defs_"; c.CookiePath = prefixTestPath })
	clock := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	portal.now = func() time.Time { return clock }
	defs.now = func() time.Time { return clock }

	jar := newBrowserJar()
	start := func(a *Auth, path string) string {
		clock = clock.Add(time.Second)
		r := httptest.NewRequest(http.MethodGet, path, nil)
		jar.attach(r)
		rec := httptest.NewRecorder()
		a.handleLogin(rec, r)
		jar.apply(rec)
		return stateOf(t, rec)
	}
	held := func(prefix, state string) bool {
		for k := range jar.cookies {
			if k[0] == prefix+cookieOIDCState+flowSuffix(state) {
				return true
			}
		}
		return false
	}

	// D starts a flow first, then P overfills its own cap, then D adds more.
	var dStates, pStates []string
	dStates = append(dStates, start(defs, prefixTestLogin))
	for i := 0; i < maxConcurrentFlows+2; i++ {
		pStates = append(pStates, start(portal, testLoginPathForStepUp))
	}
	assert.True(t, held("defs_", dStates[0]), "P's eviction under the cap must not touch D's flow")
	assert.Equal(t, maxConcurrentFlows, jar.count("portal_"+cookieOIDCState), "P holds exactly its cap")

	for i := 0; i < maxConcurrentFlows; i++ {
		dStates = append(dStates, start(defs, prefixTestLogin))
	}
	// D has now started cap+1 flows: its oldest is gone, P's flows are intact.
	assert.False(t, held("defs_", dStates[0]), "D evicts its OWN oldest flow")
	assert.Equal(t, maxConcurrentFlows, jar.count("defs_"+cookieOIDCState), "D holds exactly its cap")
	for _, s := range pStates[len(pStates)-maxConcurrentFlows:] {
		assert.True(t, held("portal_", s), "D's eviction must not touch P's flow")
	}
	assert.Equal(t, maxConcurrentFlows, jar.count("portal_"+cookieOIDCState))
	assert.Equal(t, maxConcurrentFlows, jar.count("portal_"+cookiePKCEVerifier), "no orphaned verifiers")
	assert.Equal(t, maxConcurrentFlows, jar.count("defs_"+cookiePKCEVerifier), "no orphaned verifiers")
}

// Control for the test above: WITHOUT prefixes the same two brokers collide —
// D's request carries P's state cookies, counts them as its own flows and
// clears them. Proves the test has the power to see the bug.
func TestFlowCookiePrefix_ControlUnprefixedBrokersCollide(t *testing.T) {
	portal := newPrefixAuth(t, nil)
	defs := newPrefixAuth(t, func(c *Config) { c.CookiePath = prefixTestPath })
	jar := newBrowserJar()
	for i := 0; i < maxConcurrentFlows; i++ {
		r := httptest.NewRequest(http.MethodGet, testLoginPathForStepUp, nil)
		jar.attach(r)
		rec := httptest.NewRecorder()
		portal.handleLogin(rec, r)
		jar.apply(rec)
	}
	before := jar.count(cookieOIDCState)
	r := httptest.NewRequest(http.MethodGet, prefixTestLogin, nil)
	jar.attach(r)
	rec := httptest.NewRecorder()
	defs.handleLogin(rec, r)
	cleared := 0
	for _, c := range rec.Result().Cookies() {
		if c.MaxAge < 0 && c.Path == prefixTestPath {
			cleared++
		}
	}
	assert.Equal(t, maxConcurrentFlows, before)
	assert.NotZero(t, cleared, "unprefixed, D tries to evict P's flows (the #40 bug)")
}

// A prefix that merely EXTENDS another broker's own flow-cookie name must not
// be mistaken for one of its flows: broker X (no prefix) counts only
// `vai_oidc_state_<12 hex>`, not `vai_oidc_state_zz_vai_oidc_state_<12 hex>`.
func TestFlowCookiePrefix_ExtendingPrefixIsNotCountedAsAFlow(t *testing.T) {
	plain := newPrefixAuth(t, nil)
	other := newPrefixAuth(t, func(c *Config) { c.FlowCookiePrefix = "vai_oidc_state_zz_" })
	jar := newBrowserJar()
	for i := 0; i < maxConcurrentFlows+1; i++ {
		r := httptest.NewRequest(http.MethodGet, testLoginPathForStepUp, nil)
		jar.attach(r)
		rec := httptest.NewRecorder()
		other.handleLogin(rec, r)
		jar.apply(rec)
	}
	r := httptest.NewRequest(http.MethodGet, testLoginPathForStepUp, nil)
	jar.attach(r)
	rec := httptest.NewRecorder()
	plain.handleLogin(rec, r)
	for _, c := range rec.Result().Cookies() {
		assert.GreaterOrEqual(t, c.MaxAge, 0, "nothing of the other broker is cleared: %s", c.Name)
	}
}

// A prefix that would make an invalid or browser-dropped cookie name is refused
// at New(); `__Host-` needs Path=/ and Secure.
func TestFlowCookiePrefix_Validation(t *testing.T) {
	kc := newSyncKeycloak(t)
	mk := func(mutate func(*Config)) error {
		cfg := Config{
			KeycloakURL: kc.srv.URL, Realm: testRealm, ClientID: testClientID, ClientSecret: "x",
			CallbackURL:   kc.srv.URL + testCallback,
			SessionSecret: base64.StdEncoding.EncodeToString(bytes32()),
			Logger:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		}
		mutate(&cfg)
		_, err := New(context.Background(), cfg)
		return err
	}
	for _, bad := range []string{"has space_", "semi;colon_", "eq=ual_", "comma,", "quo\"te", "tab\t", "new\nline", "ünï_", "a/b", "(x)", "{x}", "[x]", "<x>", "@x", "?x", ":x", "\\x", strings.Repeat("a", maxFlowCookiePrefixLen+1)} {
		err := mk(func(c *Config) { c.FlowCookiePrefix = bad })
		require.ErrorIs(t, err, ErrInvalidConfig, "prefix %q", bad)
	}
	for _, good := range []string{"defs_", "a", "X-1.2~3!#$%&'*+^`|_", strings.Repeat("a", maxFlowCookiePrefixLen)} {
		require.NoError(t, mk(func(c *Config) { c.FlowCookiePrefix = good }), "prefix %q", good)
	}

	// `__Host-` / `__Secure-` leading the prefix (any case) need the attributes.
	require.ErrorIs(t, mk(func(c *Config) { c.FlowCookiePrefix = "__Host-d_"; c.CookiePath = prefixTestPath }), ErrInvalidConfig)
	require.ErrorIs(t, mk(func(c *Config) { c.FlowCookiePrefix = "__host-d_"; c.CookiePath = prefixTestPath }), ErrInvalidConfig)
	require.ErrorIs(t, mk(func(c *Config) { c.FlowCookiePrefix = "__Host-d_"; c.InsecureCookie = true }), ErrInvalidConfig)
	require.ErrorIs(t, mk(func(c *Config) { c.FlowCookiePrefix = "__Secure-d_"; c.InsecureCookie = true }), ErrInvalidConfig)
	require.NoError(t, mk(func(c *Config) { c.FlowCookiePrefix = "__Host-d_" }))
	require.NoError(t, mk(func(c *Config) { c.FlowCookiePrefix = "__Secure-d_"; c.CookiePath = prefixTestPath }))
	// A plain prefix on a non-root Path is the supported combination.
	require.NoError(t, mk(func(c *Config) { c.FlowCookiePrefix = "defs_"; c.CookiePath = prefixTestPath }))
	// CookieHostPrefix still refuses a non-root Path, prefix or not.
	require.ErrorIs(t, mk(func(c *Config) {
		c.CookieHostPrefix = true
		c.FlowCookiePrefix = "defs_"
		c.CookiePath = prefixTestPath
	}), ErrInvalidConfig)
}

// Under CookieHostPrefix a prefix already starting `__Host-` is not doubled,
// and whatever the prefix, a produced name is a valid cookie that a Go
// http.Cookie accepts unchanged.
func TestFlowCookiePrefix_HostPrefixNotDoubledAndNamesValid(t *testing.T) {
	c := &Config{CookieHostPrefix: true, FlowCookiePrefix: "__Host-d_"}
	assert.Equal(t, "__Host-d_vai_oidc_state", c.flowCookieName(cookieOIDCState))
	c = &Config{CookieHostPrefix: true, FlowCookiePrefix: "__host-d_"}
	assert.Equal(t, "__host-d_vai_oidc_state", c.flowCookieName(cookieOIDCState))
	c = &Config{CookieHostPrefix: true, FlowCookiePrefix: "d_"}
	assert.Equal(t, "__Host-d_vai_oidc_state", c.flowCookieName(cookieOIDCState))

	for _, p := range []string{"", "d_", "X-1.2~3!#$%&'*+^`|_"} {
		cfg := &Config{FlowCookiePrefix: p}
		for _, base := range []string{cookieOIDCState, cookiePKCEVerifier, cookieOIDCSync, cookieOIDCMaxAge, cookieOIDCKCAction} {
			name := cfg.flowCookie(base, flowSuffix("s"))
			assert.True(t, isCookieNameToken(name), name)
			assert.Equal(t, name, (&http.Cookie{Name: name, Value: "v"}).Name)
			assert.Contains(t, (&http.Cookie{Name: name, Value: "v"}).String(), name+"=v")
		}
	}
}

// makeRoomForFlow counts a cookie as a flow only when the name continues with
// EXACTLY 12 lower-case hex characters. Three valid flows plus one decoy leave
// room for the new one unless the decoy is wrongly counted. Revert-check:
// `len(s) != 12` -> `< 12`, `> 12` or `== 0`, or a hex check that is always
// true, turns a row red.
func TestMakeRoomForFlow_OnlyExactHexSuffixIsAFlow(t *testing.T) {
	a := newPrefixAuth(t, func(c *Config) { c.FlowCookiePrefix = "defs_" })
	stateName := a.cfg.flowCookieName(cookieOIDCState) + flowSuffixSep
	rows := []struct {
		name, suffix string
		counted      bool
	}{
		{"12 hex is a flow", "0123456789ab", true},
		{"13 hex", "0123456789abc", false},
		{"11 hex", "0123456789a", false},
		{"12 non-hex", "zzzzzzzzzzzz", false},
		{"12 with one non-hex", "0123456789az", false},
		{"12 upper-case hex", "0123456789AB", false},
		{"empty", "", false},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, testLoginPathForStepUp, nil)
			for i := 0; i < maxConcurrentFlows-2; i++ {
				r.AddCookie(&http.Cookie{Name: stateName + strings.Repeat(string(rune('a'+i)), 12), Value: "1~s"})
			}
			// started 0 (no start time): the oldest, so evicted first if counted.
			r.AddCookie(&http.Cookie{Name: stateName + row.suffix, Value: "x"})
			r.AddCookie(&http.Cookie{Name: stateName + "ffffffffffff", Value: "1~s"})
			rec := httptest.NewRecorder()
			a.makeRoomForFlow(rec, r)
			cleared := 0
			for _, c := range rec.Result().Cookies() {
				if c.MaxAge < 0 {
					cleared++
				}
			}
			if row.counted {
				// cap flows held (2 + decoy + 1 = 4 = cap): one must go.
				assert.NotZero(t, cleared)
			} else {
				assert.Zero(t, cleared, "not a flow, must not be counted or evicted")
			}
		})
	}
}

// End to end with FlowCookiePrefix and NO CookieHostPrefix: login then callback
// signs in; broker A's callback given broker B's state and verifier cookies
// fails and never reaches the token endpoint.
func TestFlowCookiePrefix_LoginCallbackEndToEndAndCrossBroker(t *testing.T) {
	kc := newSyncKeycloak(t)
	tokenCalls := 0
	kc.token = func(w http.ResponseWriter, r *http.Request) {
		tokenCalls++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "a", "refresh_token": "r", "token_type": "Bearer", "expires_in": 300,
			"id_token": kc.idTokenFor(t, syncTestSubA, syncTestSidOne),
		})
	}
	brokerA := newPrefixAuthKC(t, kc, func(c *Config) { c.FlowCookiePrefix = "a_" })
	brokerB := newPrefixAuthKC(t, kc, func(c *Config) { c.FlowCookiePrefix = "b_" })
	require.False(t, brokerA.cfg.CookieHostPrefix)

	login := func(a *Auth) (string, *cookieJar) {
		jar := cookieJar{}
		rec := httptest.NewRecorder()
		a.handleLogin(rec, httptest.NewRequest(http.MethodGet, testLoginPathForStepUp, nil))
		require.Equal(t, http.StatusFound, rec.Code)
		jar.apply(rec)
		return stateOf(t, rec), &jar
	}
	callback := func(a *Auth, state string, jar *cookieJar) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, testCallback+"?code=c&state="+url.QueryEscape(state), nil)
		jar.attach(r)
		rec := httptest.NewRecorder()
		a.handleCallback(rec, r)
		return rec
	}

	stateA, jarA := login(brokerA)
	for n := range *jarA {
		require.True(t, strings.HasPrefix(n, "a_"), n)
	}
	rec := callback(brokerA, stateA, jarA)
	assert.NotNil(t, sessionCookieFrom(rec, syncTestCookie), "own login signs in")
	require.Equal(t, 1, tokenCalls)

	stateB, jarB := login(brokerB)
	cross := callback(brokerA, stateB, jarB)
	assert.Nil(t, sessionCookieFrom(cross, syncTestCookie), "A must not accept B's flow cookies")
	assert.Equal(t, 1, tokenCalls, "the token endpoint is never reached")
}
