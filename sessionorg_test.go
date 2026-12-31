package vaioidc

// Behaviour tests for Config.SessionOrg (v0.44.0): one sign-in, one
// organisation. A real Auth from New() over a fake IdP and a fake resolver
// whose answer the test sets; every test drives the production middleware.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	soOrgA        = "org-a"
	soOrgB        = "org-b"
	soOrgNameA    = "Alpha"
	soOrgNameB    = "Beta"
	soSid         = "sid-1"
	soActingGET   = "/stream/start"
	soActingTree  = "/exports/*"
	soChoicePage  = "https://id.example/app/choose"
	soPathWrite   = "/items"
	soHeaderValue = "X-Vai-Org"
)

// soBackend is the identity backend: the test sets the chosen organisation
// (or none, or "uncovered", or an outage) and reads what it was asked.
type soBackend struct {
	mu        sync.Mutex
	chosen    string // "" = none chosen
	revision  int64
	uncovered bool
	down      bool
	delay     time.Duration
	calls     atomic.Int64
	lastSID   string
	lastAsked bool
}

func (b *soBackend) resolve(ctx context.Context, in *User) (*User, error) {
	b.calls.Add(1)
	if b.delay > 0 {
		time.Sleep(b.delay)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lastSID = in.SessionID
	b.lastAsked = SessionOrgRequested(ctx)
	if b.down {
		return nil, errors.New("backend unavailable")
	}
	out := *in
	out.Memberships = []Membership{{OrgID: soOrgA, OrgName: soOrgNameA}, {OrgID: soOrgB, OrgName: soOrgNameB}}
	out.OrgID = soOrgA // the legacy default pick, which the contract must override
	if b.uncovered || in.SessionID == "" || !SessionOrgRequested(ctx) {
		return &out, nil
	}
	out.SessionOrg = &SessionOrg{OrgID: b.chosen, Revision: b.revision}
	if b.chosen == "" {
		out.Landing = &Landing{Decision: LandingDecisionOrgSelection, URL: soChoicePage}
	}
	return &out, nil
}

func newSOAuth(t *testing.T, b *soBackend, mutate func(*Config)) *Auth {
	t.Helper()
	kc := newSyncKeycloak(t)
	return newReresAuth(t, kc, &fakeResolver{answer: func(*User) (*User, error) { return nil, nil }}, func(c *Config) {
		c.UserResolver = b.resolve
		c.ReresolveOnRevalidate = false
		c.SessionOrg = SessionOrgConfig{Enabled: true, ActingGETs: []string{soActingGET, soActingTree}}
		if mutate != nil {
			mutate(c)
		}
	})
}

// coveredSession is a live session whose copy says org A, confirmed age ago.
func coveredSession(age time.Duration) *sessionPayload {
	p := agedSession(0)
	p.Sid = soSid
	p.OrgID = soOrgA
	p.Mbs = []Membership{{OrgID: soOrgA, OrgName: soOrgNameA}, {OrgID: soOrgB, OrgName: soOrgNameB}}
	p.So = &sessionOrgCopy{Rev: 1, At: time.Now().Add(-age).UnixMilli()}
	return p
}

type soServed struct {
	ran  bool
	user *User
}

func serveSO(t *testing.T, a *Auth, p *sessionPayload, method, path, header string) (*httptest.ResponseRecorder, *soServed) {
	t.Helper()
	got := &soServed{}
	h := a.RequireSession()(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got.ran = true
		got.user = UserFromContext(r.Context())
	}))
	r := sessionRequestJSON(t, a, p)
	r.Method = method
	r.URL.Path = path
	if header != "" {
		r.Header.Set(soHeaderValue, header)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec, got
}

func refusal(t *testing.T, rec *httptest.ResponseRecorder) SessionOrgRefusal {
	t.Helper()
	var body SessionOrgRefusal
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	return body
}

func TestSessionOrg_AYoungCopyServesAReadWithoutAskingTheBackend(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, nil)
	rec, got := serveSO(t, a, coveredSession(10*time.Second), http.MethodGet, "/page", "")
	require.True(t, got.ran, "status %d", rec.Code)
	assert.Equal(t, soOrgA, got.user.OrgID)
	assert.Zero(t, b.calls.Load(), "a copy younger than the read age must not ask the backend")
}

func TestSessionOrg_AnOldCopyIsReCheckedWithTheSignInIDAndTheChoiceWins(t *testing.T) {
	b := &soBackend{chosen: soOrgB, revision: 2}
	a := newSOAuth(t, b, nil)
	rec, got := serveSO(t, a, coveredSession(31*time.Second), http.MethodGet, "/page", "")
	require.True(t, got.ran)
	assert.Equal(t, int64(1), b.calls.Load())
	assert.Equal(t, soSid, b.lastSID, "the sign-in id must be forwarded")
	assert.True(t, b.lastAsked, "the resolver must be told the contract is enforced")
	assert.Equal(t, soOrgB, got.user.OrgID, "the backend's choice decides, not the first membership")
	require.NotNil(t, got.user.SessionOrg)
	assert.Equal(t, int64(2), got.user.SessionOrg.Revision)
	p := persisted(t, a, rec)
	assert.Equal(t, soOrgB, p.OrgID)
	assert.InDelta(t, time.Now().UnixMilli(), p.So.At, 5000, "the copy is confirmed now")
}

// switch in the backend; the old tab sends → 409 and the
// handler (the write) never runs.
func TestSessionOrg_AStaleTabsWriteIsRefusedAndNothingRuns(t *testing.T) {
	b := &soBackend{chosen: soOrgB, revision: 2}
	a := newSOAuth(t, b, nil)
	rec, got := serveSO(t, a, coveredSession(5*time.Second), http.MethodPost, soPathWrite, soOrgA)
	assert.False(t, got.ran, "nothing may be written in either organisation")
	require.Equal(t, http.StatusConflict, rec.Code)
	body := refusal(t, rec)
	assert.Equal(t, ErrCodeOrgChanged, body.Code)
	require.NotNil(t, body.ActiveOrg)
	assert.Equal(t, soOrgB, body.ActiveOrg.OrgID)
	assert.Equal(t, soOrgNameB, body.ActiveOrg.OrgName)
	assert.Equal(t, int64(1), b.calls.Load(), "a write older than the write age is re-checked")
}

func TestSessionOrg_AWriteNamingTheActiveOrgIsServed(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, nil)
	_, got := serveSO(t, a, coveredSession(5*time.Second), http.MethodPost, soPathWrite, soOrgA)
	require.True(t, got.ran)
	assert.Equal(t, soOrgA, got.user.OrgID)
}

func TestSessionOrg_AWriteWithoutTheHeaderIsRefused(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, nil)
	rec, got := serveSO(t, a, coveredSession(0), http.MethodDelete, soPathWrite, "")
	assert.False(t, got.ran)
	assert.Equal(t, http.StatusConflict, rec.Code)
}

func TestSessionOrg_ActingGETsAreJudgedAsWrites(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, nil)
	for path, acts := range map[string]bool{
		soActingGET: true, "/exports": true, "/exports/7/send": true,
		"/stream/start/x": false, "/exportsx": false, "/page": false,
	} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		assert.Equal(t, acts, a.SessionOrgJudgesAsWrite(r), path)
	}
	assert.True(t, a.SessionOrgJudgesAsWrite(httptest.NewRequest(http.MethodHead, soActingGET, nil)),
		"HEAD on an acting route is judged like its GET")
	assert.False(t, a.SessionOrgJudgesAsWrite(httptest.NewRequest(http.MethodHead, "/page", nil)))
	assert.False(t, a.SessionOrgJudgesAsWrite(httptest.NewRequest(http.MethodOptions, soActingGET, nil)))
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		assert.True(t, a.SessionOrgJudgesAsWrite(httptest.NewRequest(m, "/page", nil)), m)
	}
	rec, got := serveSO(t, a, coveredSession(0), http.MethodGet, soActingGET, "")
	assert.False(t, got.ran, "an acting GET without the header is refused like a write")
	assert.Equal(t, http.StatusConflict, rec.Code)
}

// the backend stopped → reading works, writing answers
// 503 once the copy is past the stale-write age, nobody is signed out.
func TestSessionOrg_BackendDownReadsGoOnWritesStopAfterTheStaleAge(t *testing.T) {
	b := &soBackend{chosen: soOrgA, down: true}
	a := newSOAuth(t, b, nil)

	_, got := serveSO(t, a, coveredSession(5*time.Minute), http.MethodGet, "/page", "")
	assert.True(t, got.ran, "a read goes on with the copy")

	_, got = serveSO(t, a, coveredSession(30*time.Second), http.MethodPost, soPathWrite, soOrgA)
	assert.True(t, got.ran, "a write goes on with a copy within the stale-write age")

	rec, got := serveSO(t, a, coveredSession(61*time.Second), http.MethodPost, soPathWrite, soOrgA)
	assert.False(t, got.ran)
	require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.Equal(t, ErrCodeOrgUnconfirmed, refusal(t, rec).Code)
	assert.Equal(t, strconv.Itoa(sessionOrgRetryAfterSeconds), rec.Header().Get("Retry-After"))
	for _, c := range rec.Result().Cookies() {
		assert.False(t, c.MaxAge < 0, "nobody is signed out because the backend is down")
	}
}

// removed from the active organisation (nothing chosen
// any more) → the write is refused and the choice page is named. The session
// STANDS (no sign-in loop), with no organisation seated.
func TestSessionOrg_NothingChosenAnyMoreAsksForTheChoiceAndKeepsTheSession(t *testing.T) {
	b := &soBackend{chosen: ""}
	a := newSOAuth(t, b, nil)
	rec, got := serveSO(t, a, coveredSession(5*time.Second), http.MethodPost, soPathWrite, soOrgA)
	assert.False(t, got.ran)
	require.Equal(t, http.StatusConflict, rec.Code)
	body := refusal(t, rec)
	assert.Equal(t, ErrCodeOrgChoiceRequired, body.Code)
	assert.Equal(t, soChoicePage, body.ChooseURL)
	assert.Nil(t, body.ActiveOrg)
	p := persisted(t, a, rec)
	assert.Empty(t, p.OrgID, "no organisation is seated, and never the first membership")
	require.NotNil(t, p.So)

	// The person comes back from the choice page without choosing: the same
	// answer again, never a redirect.
	rec, got = serveSO(t, a, p, http.MethodGet, "/page", "")
	assert.False(t, got.ran)
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Empty(t, rec.Header().Get("Location"))
}

func TestSessionOrg_TheApplicationWordsTheRefusal(t *testing.T) {
	b := &soBackend{chosen: soOrgB}
	var seen SessionOrgRefusal
	a := newSOAuth(t, b, func(c *Config) {
		c.SessionOrg.Refuse = func(w http.ResponseWriter, _ *http.Request, r SessionOrgRefusal) {
			seen = r
			w.WriteHeader(r.Status)
			_, _ = w.Write([]byte(`{"own":"envelope"}`))
		}
	})
	rec, got := serveSO(t, a, coveredSession(5*time.Second), http.MethodPost, soPathWrite, soOrgA)
	assert.False(t, got.ran)
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.JSONEq(t, `{"own":"envelope"}`, rec.Body.String())
	assert.Equal(t, ErrCodeOrgChanged, seen.Code)
	require.NotNil(t, seen.ActiveOrg)
	assert.Equal(t, soOrgB, seen.ActiveOrg.OrgID)
}

// A session the callback seated with no organisation (the person was sent to
// the choice page) is asked again on its first request, never served org-less.
func TestSessionOrg_ASessionWaitingForTheChoiceIsNeverServedOrgLess(t *testing.T) {
	b := &soBackend{chosen: soOrgB, revision: 5}
	a := newSOAuth(t, b, nil)
	p := coveredSession(0)
	p.OrgID = ""
	_, got := serveSO(t, a, p, http.MethodGet, "/page", "")
	require.True(t, got.ran)
	assert.Equal(t, soOrgB, got.user.OrgID)

	// A fresh process (no shared answer to reuse) while the backend is down.
	down := &soBackend{down: true}
	a = newSOAuth(t, down, nil)
	rec, got := serveSO(t, a, p, http.MethodGet, "/page", "")
	assert.False(t, got.ran, "with no organisation seated and no answer, nothing is served")
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

// a person the backend does not cover runs today's path.
func TestSessionOrg_AnUncoveredSessionRunsTodaysPath(t *testing.T) {
	b := &soBackend{chosen: soOrgB}
	a := newSOAuth(t, b, nil)
	p := coveredSession(0)
	p.So = nil
	_, got := serveSO(t, a, p, http.MethodPost, soPathWrite, "")
	assert.True(t, got.ran, "no header check without a copy")
	assert.Zero(t, b.calls.Load())
	assert.Nil(t, got.user.SessionOrg)
}

func TestSessionOrg_AnAnswerWithoutTheFieldMovesTheSessionBackToTodaysPath(t *testing.T) {
	b := &soBackend{uncovered: true}
	a := newSOAuth(t, b, nil)
	rec, got := serveSO(t, a, coveredSession(5*time.Second), http.MethodPost, soPathWrite, "")
	require.True(t, got.ran)
	assert.Nil(t, got.user.SessionOrg)
	assert.Nil(t, persisted(t, a, rec).So)
}

func TestSessionOrg_OffJudgesNothingEvenForACookieWithACopy(t *testing.T) {
	b := &soBackend{chosen: soOrgB}
	a := newSOAuth(t, b, func(c *Config) { c.SessionOrg = SessionOrgConfig{} })
	_, got := serveSO(t, a, coveredSession(time.Hour), http.MethodPost, soPathWrite, "")
	assert.True(t, got.ran, "the way back: switching the option off serves as before")
	assert.Zero(t, b.calls.Load())
}

func TestSessionOrg_ConcurrentRequestsShareOneBackendCall(t *testing.T) {
	b := &soBackend{chosen: soOrgA, delay: 50 * time.Millisecond}
	a := newSOAuth(t, b, nil)
	p := coveredSession(time.Minute)
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, got := serveSO(t, a, p, http.MethodPost, soPathWrite, soOrgA)
			assert.True(t, got.ran)
		}()
	}
	wg.Wait()
	assert.Equal(t, int64(1), b.calls.Load(), "one sign-in's concurrent requests share one call")
}

func TestSessionOrg_AFinishedAnswerOlderThanTheWriteAgeIsNotReused(t *testing.T) {
	var g sessionOrgFlights
	now := time.Now()
	calls := 0
	fn := func() sessionOrgResult { calls++; return sessionOrgResult{outcome: reresolveApplied} }
	clock := func() time.Time { return now }
	g.do(context.Background(), "k", now, 2*time.Second, clock, fn)
	g.do(context.Background(), "k", now.Add(time.Second), 2*time.Second, clock, fn)
	assert.Equal(t, 1, calls, "an answer within the age is shared")
	g.do(context.Background(), "k", now.Add(3*time.Second), 2*time.Second, clock, fn)
	assert.Equal(t, 2, calls, "an answer older than the age is asked again")
}

func TestSessionOrg_UpdateSessionCannotMoveACoveredOrganisation(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, nil)
	r := sessionRequest(t, a, coveredSession(0))
	rec := httptest.NewRecorder()
	require.NoError(t, a.UpdateSession(rec, r, func(u *User) { u.OrgID = soOrgB; u.SessionOrg = nil }))
	p := persisted(t, a, rec)
	assert.Equal(t, soOrgA, p.OrgID, "apps keep no switch of their own")
	require.NotNil(t, p.So)

	uncovered := coveredSession(0)
	uncovered.So = nil
	rec = httptest.NewRecorder()
	require.NoError(t, a.UpdateSession(rec, sessionRequest(t, a, uncovered), func(u *User) {
		u.SessionOrg = &SessionOrg{OrgID: soOrgB}
	}))
	assert.Nil(t, persisted(t, a, rec).So, "a consumer cannot make a session covered")
}

// The sign-in loop: a session from the server-side password exchange has
// a sign-in no browser knows, so it forwards no session id.
func TestSessionOrg_AGrantMintedSessionForwardsNoSessionID(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, nil)
	p := coveredSession(time.Minute)
	p.Src = sessionSourceGrant
	_, got := serveSO(t, a, p, http.MethodGet, "/page", "")
	require.True(t, got.ran)
	assert.Equal(t, int64(1), b.calls.Load())
	assert.Empty(t, b.lastSID, "no session id for a grant-minted session")
	assert.Nil(t, got.user.SessionOrg, "it runs today's path")

	rec := httptest.NewRecorder()
	u := &User{Sub: reresTestSub, Email: reresTestEmail, EmailVerified: true, SessionID: soSid,
		OrgID: soOrgA, SessionOrg: &SessionOrg{OrgID: soOrgA}}
	require.NoError(t, a.IssueSession(rec, httptest.NewRequest(http.MethodPost, "/login", nil), u, "idt"))
	assert.Nil(t, persisted(t, a, rec).So, "IssueSession never mints a covered session")
}

func TestSessionOrg_SessionStatusNamesTheActiveOrganisation(t *testing.T) {
	b := &soBackend{chosen: soOrgB, revision: 4}
	a := newSOAuth(t, b, nil)
	r := sessionRequest(t, a, coveredSession(time.Minute))
	rec := httptest.NewRecorder()
	a.handleSession(rec, r)
	require.Equal(t, http.StatusOK, rec.Code)
	var st SessionStatus
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &st))
	require.NotNil(t, st.ActiveOrg)
	assert.Equal(t, ActiveOrgStatus{OrgID: soOrgB, OrgName: soOrgNameB, Revision: 4}, *st.ActiveOrg)
}

func TestSessionOrg_AdmissionNeverFallsBackToTheFirstMembership(t *testing.T) {
	mbs := []Membership{{OrgID: soOrgA}, {OrgID: soOrgB}}
	u := &User{OrgID: soOrgA, Memberships: mbs, SessionOrg: &SessionOrg{OrgID: soOrgB}}
	require.NoError(t, admitSessionOrg(u))
	assert.Equal(t, soOrgB, u.OrgID)

	u = &User{OrgID: soOrgA, Memberships: mbs, SessionOrg: &SessionOrg{OrgID: "org-elsewhere"}}
	assert.ErrorIs(t, admitSessionOrg(u), errSessionOrgNotMember)

	u = &User{OrgID: soOrgA, Memberships: mbs, SessionOrg: &SessionOrg{},
		Landing: &Landing{Decision: LandingDecisionOrgSelection, URL: soChoicePage}}
	require.NoError(t, admitSessionOrg(u))
	assert.Empty(t, u.OrgID, "none chosen seats none")

	u = &User{OrgID: soOrgA, Memberships: mbs, SessionOrg: &SessionOrg{}}
	assert.ErrorIs(t, admitSessionOrg(u), errSessionOrgUnchosen, "no choice page to go to is a refusal, not a guess")

	u = &User{OrgID: soOrgA, Memberships: mbs}
	require.NoError(t, admitSessionOrg(u))
	assert.Equal(t, soOrgA, u.OrgID, "an uncovered answer is untouched")
}

func TestConfigValidate_SessionOrgRefusals(t *testing.T) {
	kc := newSyncKeycloak(t)
	b := &soBackend{}
	for name, so := range map[string]SessionOrgConfig{
		"acting GETs not stated": {Enabled: true},
		"relative acting GET":    {Enabled: true, ActingGETs: []string{"stream"}},
		"write age above read":   {Enabled: true, ActingGETs: []string{}, WriteMaxAge: time.Minute, ReadMaxAge: time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New(context.Background(), soConfig(kc, b.resolve, so))
			require.ErrorIs(t, err, ErrInvalidConfig)
		})
	}
	t.Run("no resolver", func(t *testing.T) {
		_, err := New(context.Background(), soConfig(kc, nil, SessionOrgConfig{Enabled: true, ActingGETs: []string{}}))
		require.ErrorIs(t, err, ErrInvalidConfig)
	})
	t.Run("an empty stated list is accepted", func(t *testing.T) {
		_, err := New(context.Background(), soConfig(kc, b.resolve, SessionOrgConfig{Enabled: true, ActingGETs: []string{}}))
		require.NoError(t, err)
	})
}

func soConfig(kc *syncKeycloak, res UserResolver, so SessionOrgConfig) Config {
	return Config{
		KeycloakURL: kc.srv.URL, Realm: testRealm, ClientID: testClientID, ClientSecret: "x",
		CallbackURL: kc.srv.URL + testCallback, SessionSecret: base64.StdEncoding.EncodeToString(bytes32()),
		SessionTTL: syncTestTTL, UserResolver: res, InsecureCookie: true, SessionOrg: so,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func TestSessionOrg_AFailedAnswerIsReusedForTheRetryDelay(t *testing.T) {
	var g sessionOrgFlights
	now := time.Now()
	calls := 0
	fn := func() sessionOrgResult { calls++; return sessionOrgResult{outcome: reresolveSoft} }
	clock := func() time.Time { return now }
	g.do(context.Background(), "k", now, 0, clock, fn)
	g.do(context.Background(), "k", now.Add(sessionOrgSoftReuse-time.Second), 0, clock, fn)
	assert.Equal(t, 1, calls, "an outage is not asked again on every request")
	g.do(context.Background(), "k", now.Add(sessionOrgSoftReuse+time.Second), 0, clock, fn)
	assert.Equal(t, 2, calls, "after the retry delay the backend is asked again")
}

func TestSessionOrg_SwitchedOffASessionWaitingForTheChoiceIsEndedNeverServedOrgLess(t *testing.T) {
	b := &soBackend{chosen: soOrgB}
	a := newSOAuth(t, b, func(c *Config) { c.SessionOrg = SessionOrgConfig{} })
	p := coveredSession(0)
	p.OrgID = ""
	rec, got := serveSO(t, a, p, http.MethodGet, "/page", "")
	assert.False(t, got.ran, "an org-less session is never served")
	assert.Equal(t, http.StatusUnauthorized, rec.Code)
}

func TestSessionOrg_ASharedAnswerAgesFromWhenItWasGiven(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, nil)
	p := coveredSession(time.Minute)
	answered := time.Now().Add(-10 * time.Second)
	a.applyResolution(p, &User{OrgID: soOrgA, Memberships: p.Mbs, SessionOrg: &SessionOrg{OrgID: soOrgA}}, answered)
	assert.Equal(t, answered.UnixMilli(), p.So.At, "the copy is as old as the answer, not as the moment it was applied")
}

func TestSessionOrg_RoutePatterns(t *testing.T) {
	pats := []string{"/api/v1/chat/sessions/{sessionID}/voice", "/exports/*", "/a/{x}/b/*", "/exact"}
	for path, want := range map[string]bool{
		"/api/v1/chat/sessions/s1/voice":   true,
		"/api/v1/chat/sessions//voice":     false,
		"/api/v1/chat/sessions/s1/stream":  false,
		"/api/v1/chat/sessions/s1/voice/x": false,
		"/exports":                         true,
		"/exports/1/send":                  true,
		"/a/7/b":                           true,
		"/a/7/b/c/d":                       true,
		"/a//b/c":                          false,
		"/exact":                           true,
		"/exact/":                          false,
	} {
		assert.Equal(t, want, matchesAnyRoute(path, pats), path)
	}
}

func TestSessionOrg_AWebSocketUpgradeMayStateTheOrganisationInTheQuery(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, func(c *Config) { c.SessionOrg.ActingGETs = []string{"/voice/{id}"} })
	ws := func(query, header string) (*httptest.ResponseRecorder, *soServed) {
		got := &soServed{}
		h := a.RequireSession()(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got.ran = true }))
		r := sessionRequestJSON(t, a, coveredSession(0))
		r.URL.Path = "/voice/7"
		r.URL.RawQuery = query
		r.Header.Set("Upgrade", "websocket")
		r.Header.Set("Connection", "keep-alive, Upgrade")
		if header != "" {
			r.Header.Set(soHeaderValue, header)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		return rec, got
	}
	_, got := ws("vai_org="+soOrgA, "")
	assert.True(t, got.ran, "the query states the organisation on an upgrade")
	rec, got := ws("vai_org="+soOrgB, "")
	assert.False(t, got.ran)
	assert.Equal(t, http.StatusConflict, rec.Code)
	rec, got = ws("vai_org="+soOrgB, soOrgA)
	assert.False(t, got.ran, "two different statements are no statement")
	assert.Equal(t, http.StatusConflict, rec.Code)

	// Not an upgrade: the query is never read.
	rec, got = serveSO(t, a, coveredSession(0), http.MethodPost, soPathWrite+"?vai_org="+soOrgA, "")
	assert.False(t, got.ran)
	assert.Equal(t, http.StatusConflict, rec.Code)
}

func TestSessionOrg_SignOutAndExemptPathsAreNeverJudged(t *testing.T) {
	b := &soBackend{chosen: ""}
	a := newSOAuth(t, b, func(c *Config) { c.SessionOrg.ExemptPaths = []string{"/assets/*"} })

	// A session with an organisation: neither route judges the header.
	for _, path := range []string{"/auth/logout", "/assets/app.js"} {
		_, got := serveSO(t, a, coveredSession(time.Hour), http.MethodPost, path, "")
		assert.True(t, got.ran, path)
	}

	// A session that must still choose: sign-out works...
	p := coveredSession(0)
	p.OrgID = ""
	_, got := serveSO(t, a, p, http.MethodPost, "/auth/logout", "")
	assert.True(t, got.ran, "sign-out works for a session that has to choose")
	// ...but an application's exempt route is never handed the org-less session.
	rec, got := serveSO(t, a, p, http.MethodGet, "/assets/app.js", "")
	assert.False(t, got.ran)
	assert.Equal(t, ErrCodeOrgChoiceRequired, refusal(t, rec).Code)
	assert.Zero(t, b.calls.Load(), "an exempt route does not even ask")
}

func TestSessionOrg_AnEncodedSlashFailsClosed(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, func(c *Config) { c.SessionOrg.ExemptPaths = []string{"/assets/*"} })
	r := httptest.NewRequest(http.MethodGet, "/page%2Fx", nil)
	assert.True(t, a.SessionOrgJudgesAsWrite(r), "an encoded slash is judged as a write")
	r = httptest.NewRequest(http.MethodGet, "/assets%2F..%2Fapi/x", nil)
	assert.False(t, a.sessionOrgExemptPath(r), "and is never exempt")
	r = httptest.NewRequest(http.MethodGet, "/%61ssets/x", nil)
	assert.False(t, a.sessionOrgExemptPath(r), "any non-canonical escaping is never exempt")
	assert.True(t, a.SessionOrgJudgesAsWrite(r), "and is judged as a write")
	r = httptest.NewRequest(http.MethodPost, "/%61uth/logout", nil)
	assert.False(t, a.sessionOrgOwnRoute(r), "nor an own route")
	r = httptest.NewRequest(http.MethodGet, "/a%20b", nil)
	assert.False(t, a.SessionOrgJudgesAsWrite(r), "a canonically escaped path is matched normally")
}

func TestSessionOrg_AnOptionalReadWithoutAnOrganisationIsServedAnonymous(t *testing.T) {
	b := &soBackend{chosen: ""}
	a := newSOAuth(t, b, nil)
	p := coveredSession(0)
	p.OrgID = ""
	var ran, pending bool
	var user *User
	var why SessionOrgRefusal
	h := a.OptionalSession()(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		ran, user = true, UserFromContext(r.Context())
		why, pending = SessionOrgPendingFromContext(r.Context())
	}))
	r := sessionRequest(t, a, p)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	assert.True(t, ran, "a page under OptionalSession is rendered")
	assert.Nil(t, user, "but never with an org-less session")
	require.True(t, pending, "the application learns the person is signed in and must choose")
	assert.Equal(t, ErrCodeOrgChoiceRequired, why.Code)
	assert.Equal(t, soChoicePage, why.ChooseURL)

	// No cookie at all: nothing is pending, it is a plain anonymous visitor.
	ran = false
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/page", nil))
	assert.True(t, ran)
	assert.False(t, pending)

	ran = false
	r = sessionRequestJSON(t, a, p)
	r.Method = http.MethodPost
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	assert.False(t, ran, "a write is a write on an optional route")
	assert.Equal(t, http.StatusConflict, rec.Code)
}

func TestSessionOrg_TheChangePageTravelsWithTheCopy(t *testing.T) {
	const change = "https://id.example/app/org"
	p := coveredSession(0)
	p.fromUser(&User{OrgID: soOrgA, Memberships: p.Mbs, SessionOrg: &SessionOrg{OrgID: soOrgA, Revision: 3, ChangeURL: change}})
	assert.Equal(t, change, p.toUser().SessionOrg.ChangeURL)
	assert.Equal(t, change, activeOrgStatus(p).ChangeURL)
}

func TestSessionOrg_APleaseChooseAnswerIsNeverReused(t *testing.T) {
	b := &soBackend{chosen: ""}
	a := newSOAuth(t, b, nil)
	p := coveredSession(5 * time.Second)
	p.OrgID = ""
	rec, _ := serveSO(t, a, p, http.MethodGet, "/page", "")
	require.Equal(t, http.StatusConflict, rec.Code)

	b.mu.Lock()
	b.chosen = soOrgB
	b.mu.Unlock()
	_, got := serveSO(t, a, p, http.MethodGet, "/page", "")
	require.True(t, got.ran, "after the choice the next request is served at once")
	assert.Equal(t, soOrgB, got.user.OrgID)
	assert.Equal(t, int64(2), b.calls.Load())
}

func TestSessionOrg_ReuseRules(t *testing.T) {
	soft := sessionOrgResult{outcome: reresolveSoft}
	assert.True(t, soft.reusable(sessionOrgSoftReuse, time.Minute))
	assert.False(t, soft.reusable(sessionOrgSoftReuse+time.Second, time.Minute),
		"a failed answer is reused for the retry delay only, not for the read age")
	choose := sessionOrgResult{outcome: reresolveApplied, resolved: &User{SessionOrg: &SessionOrg{}}}
	assert.False(t, choose.reusable(0, time.Minute))
	chosen := sessionOrgResult{outcome: reresolveApplied, resolved: &User{OrgID: soOrgA, SessionOrg: &SessionOrg{OrgID: soOrgA}}}
	assert.True(t, chosen.reusable(time.Second, 2*time.Second))
	assert.False(t, chosen.reusable(3*time.Second, 2*time.Second))
}

func TestSessionOrg_CleanedPathsFailClosed(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, func(c *Config) { c.SessionOrg.ExemptPaths = []string{"/assets/*"} })
	for _, p := range []string{"/stream/start/", "//stream/start", "/a/./b"} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.URL.Path = p
		assert.True(t, a.SessionOrgJudgesAsWrite(r), p)
	}
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.URL.Path = "/assets/../items"
	assert.False(t, a.sessionOrgExemptPath(r), "a path the router cleans is never exempt")
}

// A page is commonly opened as "/app/". It cannot state an organisation, so judging it as a write refused every load.
func TestSessionOrg_APageLoadWithATrailingSlashIsARead(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, nil)
	for _, m := range []string{http.MethodGet, http.MethodHead} {
		rec, got := serveSO(t, a, coveredSession(0), m, "/app/", "")
		assert.True(t, got.ran, m)
		assert.Equal(t, http.StatusOK, rec.Code, m)
	}
	for _, p := range []string{soActingGET + "/", "/exports/", "/exports/7/", "/app//", "//app/", "/a/../app/", "//"} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.URL.Path = p
		assert.True(t, a.SessionOrgJudgesAsWrite(r), "still judged as a write: %s", p)
	}
	escaped := httptest.NewRequest(http.MethodGet, "/a%2Fpp/", nil)
	assert.True(t, a.SessionOrgJudgesAsWrite(escaped), "an escaped form is not only a trailing slash")
	assert.True(t, a.SessionOrgJudgesAsWrite(httptest.NewRequest(http.MethodPost, "/app/", nil)))
}

func TestSessionOrg_EveryWebSocketUpgradeIsAWrite(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, nil)
	r := httptest.NewRequest(http.MethodGet, "/ws", nil)
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Connection", "Upgrade")
	assert.True(t, a.SessionOrgJudgesAsWrite(r), "an unlisted upgrade is judged too")
}

func TestSessionOrg_AResolverDroppingTheSessionIDKeepsTheSignIn(t *testing.T) {
	b := &soBackend{chosen: soOrgA}
	a := newSOAuth(t, b, nil)
	p := coveredSession(time.Minute)
	a.applyResolution(p, &User{OrgID: soOrgA, Memberships: p.Mbs, SessionOrg: &SessionOrg{OrgID: soOrgA}}, time.Now())
	assert.Equal(t, soSid, p.Sid)
}

func TestSessionOrg_ABrowserGetsOnePageNotARedirect(t *testing.T) {
	b := &soBackend{chosen: ""}
	a := newSOAuth(t, b, nil)
	got := &soServed{}
	h := a.RequireSession()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { got.ran = true }))
	p := coveredSession(5 * time.Second)
	p.OrgID = ""
	r := sessionRequest(t, a, p)
	r.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	assert.False(t, got.ran)
	assert.Equal(t, http.StatusConflict, rec.Code)
	assert.Empty(t, rec.Header().Get("Location"))
	assert.Contains(t, rec.Header().Get("Content-Type"), "text/html")
	assert.Contains(t, rec.Body.String(), soChoicePage)
}

func TestSessionOrg_AConsumerMutationCannotMoveTheCopy(t *testing.T) {
	a := newSOAuth(t, &soBackend{chosen: soOrgA}, nil)
	p := coveredSession(time.Second)
	p.So.Cu = "https://id.example/app/change"
	u := p.toUser()
	u.OrgID = soOrgB
	u.SessionOrg = &SessionOrg{OrgID: soOrgB, Revision: 99, ChangeURL: "https://evil.example/"}
	a.applyUserMutation(p, u)
	assert.Equal(t, soOrgA, p.OrgID)
	require.NotNil(t, p.So)
	assert.Equal(t, int64(1), p.So.Rev, "the revision written by the consumer does not stick")
	assert.Equal(t, "https://id.example/app/change", p.So.Cu)
}

func TestSessionOrg_ASharedAnswerIsStampedWhenAsked(t *testing.T) {
	var g sessionOrgFlights
	asked := time.Unix(1000, 0)
	now := asked
	clock := func() time.Time { return now }
	res := g.do(context.Background(), "k", asked, time.Minute, clock, func() sessionOrgResult {
		now = asked.Add(4 * time.Second) // the backend took 4 s to answer
		return sessionOrgResult{outcome: reresolveApplied}
	})
	assert.Equal(t, asked, res.at, "the answer is as old as the question")
}

func TestSessionOrg_AFailedAnswerIsStampedWhenItCameBack(t *testing.T) {
	var g sessionOrgFlights
	asked := time.Unix(1000, 0)
	now := asked
	clock := func() time.Time { return now }
	res := g.do(context.Background(), "k", asked, time.Minute, clock, func() sessionOrgResult {
		now = asked.Add(sessionOrgSoftReuse + time.Second) // the backend timed out
		return sessionOrgResult{outcome: reresolveSoft}
	})
	assert.Equal(t, now, res.at)
	again := g.do(context.Background(), "k", now, time.Minute, clock, func() sessionOrgResult {
		t.Fatal("a fresh failed answer is reused, not asked again")
		return sessionOrgResult{}
	})
	assert.Equal(t, reresolveSoft, again.outcome)
}

func TestSessionOrg_AJoinerReAsksWhenTheSharedAnswerIsTooOld(t *testing.T) {
	var g sessionOrgFlights
	t0 := time.Unix(1000, 0)
	release := make(chan struct{})
	started := make(chan struct{})
	var calls atomic.Int64
	clock := func() time.Time { return t0 }
	go g.do(context.Background(), "k", t0, time.Minute, clock, func() sessionOrgResult {
		calls.Add(1)
		close(started)
		<-release
		return sessionOrgResult{outcome: reresolveApplied}
	})
	<-started
	done := make(chan sessionOrgResult)
	arrived := t0.Add(10 * time.Second) // a write arriving 10 s after the call was asked
	go func() {
		done <- g.do(context.Background(), "k", arrived, 2*time.Second, func() time.Time { return arrived }, func() sessionOrgResult {
			calls.Add(1)
			return sessionOrgResult{outcome: reresolveApplied}
		})
	}()
	time.Sleep(20 * time.Millisecond) // let the write join the call in flight
	close(release)
	res := <-done
	assert.Equal(t, int64(2), calls.Load(), "the write asked again instead of taking a 10 s old answer")
	assert.Equal(t, arrived, res.at)
}

func TestSessionOrg_ACancelledWaiterIsMarked(t *testing.T) {
	var g sessionOrgFlights
	release := make(chan struct{})
	started := make(chan struct{})
	go g.do(context.Background(), "k", time.Now(), time.Minute, time.Now, func() sessionOrgResult {
		close(started)
		<-release
		return sessionOrgResult{outcome: reresolveApplied}
	})
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res := g.do(ctx, "k", time.Now(), time.Minute, time.Now, func() sessionOrgResult { return sessionOrgResult{} })
	close(release)
	assert.True(t, res.cancelled)
	assert.Equal(t, reresolveSoft, res.outcome)
}

func TestSessionOrg_APendingSessionWithTheBackendDownNeverWrites(t *testing.T) {
	b := &soBackend{down: true}
	a := newSOAuth(t, b, nil)
	p := coveredSession(time.Hour)
	p.OrgID = ""
	rec, got := serveSO(t, a, p, http.MethodPost, "/items", soOrgA)
	assert.False(t, got.ran, "the client's header is compared, never seated")
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
}

func TestSessionOrg_TheAccessorsRefuseASessionThatMustChoose(t *testing.T) {
	a := newSOAuth(t, &soBackend{}, func(c *Config) { c.RetainTokens = true })
	p := coveredSession(0)
	p.OrgID = ""
	r := sessionRequest(t, a, p) // no middleware on this route
	_, err := a.Session(r)
	assert.ErrorIs(t, err, ErrSessionOrgPending)
	_, err = a.AccessToken(httptest.NewRecorder(), r)
	assert.ErrorIs(t, err, ErrSessionOrgPending)

	u, err := a.Session(sessionRequest(t, a, coveredSession(0)))
	require.NoError(t, err)
	assert.Equal(t, soOrgA, u.OrgID)
}

func TestSessionOrg_MuxSpellingsAreRefused(t *testing.T) {
	for _, p := range []string{"/x/{$}", "/files/{path...}"} {
		c := Config{UserResolver: (&soBackend{}).resolve, SessionOrg: SessionOrgConfig{Enabled: true, ActingGETs: []string{p}}}
		assert.ErrorIs(t, c.validateSessionOrg(), ErrInvalidConfig, p)
	}
}

func TestSessionOrg_AnUpgradeNamedOnASecondConnectionLineIsSeen(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/ws", nil)
	r.Header.Set("Upgrade", "websocket")
	r.Header.Add("Connection", "keep-alive")
	r.Header.Add("Connection", "Upgrade")
	assert.True(t, isWebSocketUpgrade(r))
}

func TestSessionOrg_AConsumerCannotDropTheSignInsSid(t *testing.T) {
	a := newSOAuth(t, &soBackend{chosen: soOrgA}, nil)
	p := coveredSession(time.Second)
	u := p.toUser()
	u.SessionID = ""
	a.applyUserMutation(p, u)
	assert.Equal(t, soSid, p.Sid)
}

func TestSessionOrg_AccessorsEndAnUnseatedSessionWhenTheOptionIsOff(t *testing.T) {
	a := newSOAuth(t, &soBackend{}, func(c *Config) { c.SessionOrg.Enabled = false })
	p := coveredSession(0)
	p.OrgID = ""
	_, err := a.Session(sessionRequest(t, a, p))
	assert.ErrorIs(t, err, ErrSessionRevoked)
}

func TestSessionOrg_UpdateSessionRefusesASessionThatMustChoose(t *testing.T) {
	a := newSOAuth(t, &soBackend{}, nil)
	p := coveredSession(0)
	p.OrgID = ""
	ran := false
	err := a.UpdateSession(httptest.NewRecorder(), sessionRequest(t, a, p), func(*User) { ran = true })
	assert.ErrorIs(t, err, ErrSessionOrgPending)
	assert.False(t, ran)
	_, err = a.UpdateSessionIf(httptest.NewRecorder(), sessionRequest(t, a, p), func(*User) bool { ran = true; return true })
	assert.ErrorIs(t, err, ErrSessionOrgPending)
	assert.False(t, ran)
}

func TestSessionOrg_UpgradeIsReadAsTokens(t *testing.T) {
	for name, set := range map[string]func(http.Header){
		"comma list":  func(h http.Header) { h.Set("Upgrade", "h2c, websocket") },
		"second line": func(h http.Header) { h.Add("Upgrade", "h2c"); h.Add("Upgrade", "websocket") },
	} {
		r := httptest.NewRequest(http.MethodGet, "/ws", nil)
		set(r.Header)
		r.Header.Set("Connection", "Upgrade")
		assert.True(t, isWebSocketUpgrade(r), name)
	}
}
