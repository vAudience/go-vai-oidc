package vaioidc

// One sign-in, one organisation (v0.44.0) — Config.SessionOrg.
//
// # What it is for
//
// A person who belongs to several organisations chooses ONE of them right
// after signing in, on the identity backend's own page, and that choice holds
// for every application of the realm at once. The applications keep no
// organisation of their own: what a session holds is a COPY of the backend's
// answer, with an age, and this file decides when the copy is old enough to be
// asked again and what a request may do in the meantime.
//
// # How the answer arrives
//
// The UserResolver carries it. When SessionOrg.Enabled, the library tells the
// resolver so on the context (SessionOrgRequested); a resolver that supports
// the contract then forwards the sign-in's session id (User.SessionID, the
// verified ID token's `sid`) and sets User.SessionOrg from the backend's answer.
//
//   - User.SessionOrg == nil — the backend did not answer under the contract
//     for this person (not covered, an older backend, or no `sid` to send).
//     Everything runs exactly as without this feature, header check included.
//   - User.SessionOrg.OrgID != "" — the organisation chosen for this sign-in.
//     It must be one of User.Memberships, and it IS the session's OrgID.
//   - User.SessionOrg.OrgID == "" — nothing is chosen yet (or the chosen one is
//     no longer the person's). ⛔ No organisation is seated, and the first
//     membership is NOT a fallback: a login is admitted only when the landing
//     decision redirects to the backend's choice page; a live session ends.
//
// # What a request may do (the middleware)
//
//   - A read is served from a copy at most SessionOrg.ReadMaxAge old (30 s).
//   - A write — every method but GET, HEAD and OPTIONS, plus the GET routes the
//     application names as acting (SessionOrg.ActingGETs) — needs a copy at
//     most SessionOrg.WriteMaxAge old (2 s), and the browser must state the
//     organisation its page was built for in SessionOrg.Header. A missing or
//     different value is answered 409 ORG_CHANGED and the handler never runs,
//     so nothing is written in either organisation.
//   - When the backend does not answer: reads go on with the copy; writes go on
//     with a copy at most SessionOrg.StaleWriteMaxAge old (60 s), then 503 with
//     Retry-After. Nobody is signed out because the backend is down.
//
// Every session this library serves is a browser session (it is a cookie), so
// every covered session is judged. ⚠️ Only the middleware judges: a handler that
// authorises with Auth.Session(r) on a route without RequireSession or
// OptionalSession gets no check at all. Callers without a browser — API keys,
// service calls, a person's bearer token — never reach this middleware.

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SessionOrg is the identity backend's answer about the organisation chosen
// for one sign-in (v0.44.0). See the file comment for what each value means.
type SessionOrg struct {
	// OrgID is the organisation chosen for this sign-in; empty = none chosen.
	OrgID string `json:"org_id,omitempty"`
	// Revision grows by one with every change of the choice. A page compares it
	// on focus to learn that the organisation moved under it.
	Revision int64 `json:"revision,omitempty"`
	// ChangeURL is the backend's page where the organisation is changed, an
	// absolute URL already admitted by the resolver; empty = none configured
	// (show the name without a link). A page may append its return address.
	ChangeURL string `json:"change_url,omitempty"`
}

// SessionOrgConfig switches on and tunes the one-organisation-per-sign-in
// contract. The zero value is OFF: nothing is sent and nothing is judged.
type SessionOrgConfig struct {
	// Enabled turns the contract on for this application. It requires a
	// UserResolver (the answer arrives through it). Turning it off is the way
	// back: sessions that carry a copy are then served by today's rules, and
	// the resolver stops forwarding the session id.
	Enabled bool

	// ActingGETs names the GET routes that ACT (start a model call, send an
	// export, …) and are therefore judged as writes. An entry is an exact path,
	// or a prefix ending in "/*". Paths are matched against r.URL.Path as the
	// middleware sees it (after any prefix the router strips).
	//
	// ⛔ IT MUST BE STATED. New() refuses Enabled with a nil slice: an
	// application with no acting GET says so with an empty, non-nil slice, so
	// that "nobody thought about it" cannot look like "there are none". Test
	// the list with Auth.SessionOrgJudgesAsWrite.
	ActingGETs []string

	// Header is the request header in which the browser states the
	// organisation its page was built for. Default "X-Vai-Org".
	Header string

	// QueryParam is where a WebSocket upgrade — and ONLY an upgrade, because a
	// browser cannot set a header on one — may state the organisation when the
	// header is absent. Default "vai_org". When both are present and differ,
	// the request is refused. It is an organisation id, never a secret.
	QueryParam string

	// ExemptPaths are routes the check never judges (same patterns as
	// ActingGETs). The library's own routes (sign-in, callback, sign-out,
	// session, session sync) under the mount LoginPath names are always exempt:
	// sign-out must work for a session that still has to choose.
	ExemptPaths []string

	// ReadMaxAge bounds the age of the copy a read is served with. Default 30s.
	ReadMaxAge time.Duration
	// WriteMaxAge bounds the age of the copy a write is judged against.
	// Default 2s.
	WriteMaxAge time.Duration
	// StaleWriteMaxAge is how old a copy may be for a write to go on while the
	// backend does not answer. Past it a write answers 503. Default 60s.
	StaleWriteMaxAge time.Duration

	// Refuse writes the answer to a refused request, so an application can
	// word it in its own error envelope. The PACKAGE decides; the hook only
	// words it, and it must answer refusal.Status. Nil = the default JSON body
	// (SessionOrgRefusal). ⛔ It must not redirect a browser to ChooseURL on
	// its own: a person who came back from the choice page without choosing
	// would loop. Show one page with the reason and a button instead.
	Refuse func(w http.ResponseWriter, r *http.Request, refusal SessionOrgRefusal)
}

const (
	defaultSessionOrgHeader           = "X-Vai-Org"
	defaultSessionOrgQueryParam       = "vai_org"
	defaultSessionOrgReadMaxAge       = 30 * time.Second
	defaultSessionOrgWriteMaxAge      = 2 * time.Second
	defaultSessionOrgStaleWriteMaxAge = 60 * time.Second

	// sessionOrgRetryAfterSeconds is the Retry-After of a 503 while the backend
	// does not answer.
	sessionOrgRetryAfterSeconds = 5
	// sessionOrgSoftReuse is how long a failed backend answer is reused
	// before the backend is asked again.
	sessionOrgSoftReuse = sessionOrgRetryAfterSeconds * time.Second

	// actingGETPrefixSuffix marks an ActingGETs entry as a prefix.
	actingGETPrefixSuffix = "/*"

	// ErrCodeOrgChanged is the code of the 409 a write gets when the browser's
	// organisation is not the sign-in's (or it named none).
	ErrCodeOrgChanged = "ORG_CHANGED"
	// ErrCodeOrgUnconfirmed is the code of the 503 a request gets when the
	// organisation cannot be confirmed because the backend does not answer.
	ErrCodeOrgUnconfirmed = "ORG_UNCONFIRMED"
	// ErrCodeOrgChoiceRequired is the code of the 409 a request gets while no
	// organisation is chosen for the sign-in (or the chosen one is no longer
	// the person's). The session stands; ChooseURL names the choice page.
	ErrCodeOrgChoiceRequired = "ORG_CHOICE_REQUIRED"

	msgOrgChanged     = "the organisation of this sign-in has changed; reload the page"
	msgOrgUnconfirmed = "the organisation of this sign-in cannot be confirmed right now; try again"
	msgOrgChoice      = "choose the organisation for this sign-in first"

	logMsgSessionOrgRefused = "session organisation: request refused"
	logMsgSessionOrgPinned  = "session organisation: UpdateSession may not change a covered session's organisation; kept"
	headerRetryAfter        = "Retry-After"
	logKeySessionOrgCode    = "code"
)

var (
	// errSessionOrgNotMember marks an answer whose chosen organisation is not
	// one of the person's memberships. Fail closed: the copy would seat an
	// organisation the same answer says the person does not belong to.
	errSessionOrgNotMember = errors.New("vai-oidc: session organisation is not one of the memberships")
	// errSessionOrgUnchosen marks an answer with no organisation chosen and no
	// redirect to the page where one is chosen.
	errSessionOrgUnchosen = errors.New("vai-oidc: no session organisation chosen and no choice page to send the browser to")
)

type sessionOrgKey struct{}

// ContextWithSessionOrg returns ctx marked as the library marks it when
// SessionOrg.Enabled, so a resolver's covered arm can be tested.
func ContextWithSessionOrg(ctx context.Context) context.Context {
	return context.WithValue(ctx, sessionOrgKey{}, true)
}

// SessionOrgRequested reports whether the library asks the resolver for the
// sign-in's organisation (SessionOrg.Enabled). A resolver forwards the session
// id ONLY then: an answer under the contract is safe only where the library
// enforces it.
func SessionOrgRequested(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	on, _ := ctx.Value(sessionOrgKey{}).(bool)
	return on
}

func (c *SessionOrgConfig) applyDefaults() {
	if c.Header == "" {
		c.Header = defaultSessionOrgHeader
	}
	if c.QueryParam == "" {
		c.QueryParam = defaultSessionOrgQueryParam
	}
	if c.ReadMaxAge <= 0 {
		c.ReadMaxAge = defaultSessionOrgReadMaxAge
	}
	if c.WriteMaxAge <= 0 {
		c.WriteMaxAge = defaultSessionOrgWriteMaxAge
	}
	if c.StaleWriteMaxAge <= 0 {
		c.StaleWriteMaxAge = defaultSessionOrgStaleWriteMaxAge
	}
}

func (c *Config) validateSessionOrg() error {
	if !c.SessionOrg.Enabled {
		return nil
	}
	if c.UserResolver == nil {
		return fmt.Errorf("SessionOrg.Enabled is set but UserResolver is nil: the organisation arrives through the resolver: %w", ErrInvalidConfig)
	}
	if c.SessionOrg.ActingGETs == nil {
		return fmt.Errorf("SessionOrg.ActingGETs must be stated when SessionOrg.Enabled (an empty, non-nil list says there is no acting GET): %w", ErrInvalidConfig)
	}
	for _, list := range []struct {
		name     string
		patterns []string
	}{{"ActingGETs", c.SessionOrg.ActingGETs}, {"ExemptPaths", c.SessionOrg.ExemptPaths}} {
		for _, p := range list.patterns {
			if !strings.HasPrefix(p, "/") {
				return fmt.Errorf("SessionOrg.%s entry %q must be an absolute path: %w", list.name, p, ErrInvalidConfig)
			}
			if strings.Contains(p, "{}") {
				return fmt.Errorf("SessionOrg.%s entry %q has an unnamed placeholder: %w", list.name, p, ErrInvalidConfig)
			}
			if strings.Contains(p, "{$}") || strings.Contains(p, "...}") {
				// net/http's "{$}" and "{name...}" mean other things than this
				// matcher's one-segment placeholder: refused, never misread.
				return fmt.Errorf("SessionOrg.%s entry %q uses {$} or {name...}, which these patterns do not support (use an exact path or /prefix/*): %w", list.name, p, ErrInvalidConfig)
			}
		}
	}
	if c.SessionOrg.WriteMaxAge > c.SessionOrg.ReadMaxAge {
		return fmt.Errorf("SessionOrg.WriteMaxAge must not exceed ReadMaxAge: %w", ErrInvalidConfig)
	}
	return nil
}

// admitSessionOrg applies the contract to an admitted answer: a chosen
// organisation becomes the session's OrgID, none chosen seats none. It returns
// an error for an answer the contract does not admit.
func admitSessionOrg(u *User) error {
	if u == nil || u.SessionOrg == nil {
		return nil
	}
	if u.SessionOrg.OrgID != "" {
		if !isMemberOf(u.Memberships, u.SessionOrg.OrgID) {
			return errSessionOrgNotMember
		}
		u.OrgID = u.SessionOrg.OrgID
		return nil
	}
	// ⛔ Never the first membership: that is the fallback the contract forbids.
	u.OrgID = ""
	if _, redirects := u.Landing.RedirectTarget(); !redirects {
		return errSessionOrgUnchosen
	}
	return nil
}

// SessionOrgJudgesAsWrite reports whether the middleware judges r as a write:
// every method but GET, HEAD and OPTIONS, and the GET routes named in
// SessionOrg.ActingGETs. Applications test their acting routes with it.
func (a *Auth) SessionOrgJudgesAsWrite(r *http.Request) bool {
	if isWebSocketUpgrade(r) {
		// Every WebSocket upgrade is a write: a socket opened from a stale tab
		// would otherwise act in the organisation that is active now.
		return true
	}
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		// HEAD is judged like GET: a router may serve HEAD with the GET
		// handler, and an acting GET must not be reachable as an unjudged HEAD.
		if p, ok := onlyTrailingSlash(r); ok {
			// "/app/" is how a page is commonly opened, and a page load cannot
			// state an organisation: judged as what it is without the slash.
			return a.isActingGET(p) || a.isActingGET(r.URL.Path)
		}
		return hasNonCanonicalPath(r) || a.isActingGET(r.URL.Path)
	case http.MethodOptions:
		return false
	default:
		return true
	}
}

func (a *Auth) isActingGET(path string) bool {
	return matchesAnyRoute(path, a.cfg.SessionOrg.ActingGETs)
}

// hasNonCanonicalPath reports whether the request path was sent in a form
// other than its canonical escaping (r.URL.RawPath is set only then: "%2F",
// "%61", …). A router that matches on the escaped form then sees another path
// than the decoded r.URL.Path these patterns are matched against, so such a
// request fails CLOSED: judged as a write, never exempt, never an own route.
//
// The same holds for a path a router CLEANS before routing ("//x", "/a/../b",
// a trailing slash): path.Clean(p) != p is non-canonical too.
func hasNonCanonicalPath(r *http.Request) bool {
	return r.URL.RawPath != "" || path.Clean(r.URL.Path) != r.URL.Path
}

// onlyTrailingSlash returns the path without its trailing slash when that one
// slash is ALL that separates the path from its canonical form. "//", "/x//",
// "/a/../b/" and an escaped form (RawPath) are not that.
func onlyTrailingSlash(r *http.Request) (string, bool) {
	p, had := strings.CutSuffix(r.URL.Path, "/")
	if !had || p == "" || p == "/" || r.URL.RawPath != "" || path.Clean(p) != p {
		return "", false
	}
	return p, true
}

// matchesAnyRoute reports whether path matches one of the route patterns: an
// exact path, a prefix ending in "/*" (the prefix itself and everything below
// it), or a path whose `{name}` segments each stand for exactly one non-empty
// segment (and may be combined with a trailing "/*").
func matchesAnyRoute(path string, patterns []string) bool {
	for _, p := range patterns {
		if routeMatches(path, p) {
			return true
		}
	}
	return false
}

func routeMatches(path, pattern string) bool {
	prefix, tree := strings.CutSuffix(pattern, actingGETPrefixSuffix)
	ps := strings.Split(prefix, "/")
	xs := strings.Split(path, "/")
	if len(xs) < len(ps) || (!tree && len(xs) != len(ps)) {
		return false
	}
	for i, seg := range ps {
		if isRoutePlaceholder(seg) {
			if xs[i] == "" {
				return false
			}
			continue
		}
		if xs[i] != seg {
			return false
		}
	}
	return true
}

func isRoutePlaceholder(seg string) bool {
	return len(seg) > 2 && strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}")
}

// sessionOrgVerdict is what enforceSessionOrg decided.
type sessionOrgVerdict int

const (
	// sessionOrgServe: serve the request with the returned payload.
	sessionOrgServe sessionOrgVerdict = iota
	// sessionOrgAnswered: the response is written; do not call the handler.
	sessionOrgAnswered
	// sessionOrgEnded: the session no longer stands; treat as signed out.
	sessionOrgEnded
	// sessionOrgAnonymous: serve the request WITHOUT the session (optional
	// routes only); the session itself stands.
	sessionOrgAnonymous
)

// enforceSessionOrg brings a covered session's copy to the age the request
// needs and judges a write against the browser's stated organisation.
func (a *Auth) enforceSessionOrg(w http.ResponseWriter, r *http.Request, payload *sessionPayload, optional bool) (*sessionPayload, sessionOrgVerdict) {
	if payload == nil || payload.So == nil {
		// Not covered: today's path, without the header check.
		return payload, sessionOrgServe
	}
	if !a.cfg.SessionOrg.Enabled {
		// The way back: the option was switched off under a covered cookie.
		// ⛔ A session waiting for the choice holds NO organisation, and several
		// consumers read an empty one as every tenant: it is ended, and the next
		// sign-in seats one by today's rule. A session with one is served as is.
		if payload.OrgID == "" {
			clearSessionCookie(w, a.cfg.CookieName, a.cfg.CookiePath, a.cfg.secureCookie())
			return nil, sessionOrgEnded
		}
		return payload, sessionOrgServe
	}
	write := a.SessionOrgJudgesAsWrite(r)
	// ⚠️ On an OPTIONAL route a read that cannot be given an organisation is
	// served WITHOUT the session (as for no session at all), never org-less and
	// never as a JSON refusal: OptionalSession is what pages, assets and forms
	// opened from a mail run under. A write is a write on any route.
	anonymous := optional && !write
	maxAge := a.cfg.SessionOrg.ReadMaxAge
	if write {
		maxAge = a.cfg.SessionOrg.WriteMaxAge
	}
	now := a.clock()
	age := now.Sub(time.UnixMilli(payload.So.At))

	if payload.OrgID == "" || age > maxAge {
		res := a.sessionOrgFlights.do(r.Context(), flightKey(flightKindSessionOrg, payload.Sub, payload.Sid), now, maxAge, a.clock, func() sessionOrgResult {
			ctx, cancel := sharedContext(r)
			defer cancel()
			leader := *payload
			outcome, resolved := a.reresolve(ctx, r.URL.Path, &leader, nil)
			return sessionOrgResult{outcome: outcome, resolved: resolved}
		})
		switch res.outcome {
		case reresolveEnded:
			clearSessionCookie(w, a.cfg.CookieName, a.cfg.CookiePath, a.cfg.secureCookie())
			return nil, sessionOrgEnded
		case reresolveSoft:
			// The backend did not answer. Reads go on with the copy; a write
			// goes on only while the copy is young enough; a session with no
			// organisation seated cannot be served at all.
			if payload.OrgID == "" || (write && (res.cancelled || age > a.cfg.SessionOrg.StaleWriteMaxAge)) {
				if anonymous {
					notePendingSessionOrg(r, unconfirmedRefusal(payload))
					return nil, sessionOrgAnonymous
				}
				a.refuseSessionOrg(w, r, payload, http.StatusServiceUnavailable, ErrCodeOrgUnconfirmed)
				return payload, sessionOrgAnswered
			}
		case reresolveApplied:
			a.applyResolution(payload, res.resolved, res.at)
			a.writeSession(w, payload)
			if payload.So == nil {
				// The backend moved this person back to today's path.
				return payload, sessionOrgServe
			}
			if payload.OrgID == "" {
				// Nothing chosen (any more). The session STANDS — this is not
				// "signed out" — and the application shows the choice page's
				// address; it never redirects there itself (no loop).
				chooseURL, _ := res.resolved.Landing.RedirectTarget()
				if anonymous {
					notePendingSessionOrg(r, choiceRefusal(payload, chooseURL))
					return nil, sessionOrgAnonymous
				}
				a.refuseSessionOrgChoice(w, r, payload, chooseURL)
				return payload, sessionOrgAnswered
			}
		}
	}

	if payload.OrgID == "" {
		// An applied answer always seats one or is refused above; this is the
		// defensive floor, never a guess.
		if anonymous {
			notePendingSessionOrg(r, unconfirmedRefusal(payload))
			return nil, sessionOrgAnonymous
		}
		a.refuseSessionOrg(w, r, payload, http.StatusServiceUnavailable, ErrCodeOrgUnconfirmed)
		return payload, sessionOrgAnswered
	}
	if write {
		if stated, ok := a.statedOrg(r); !ok || stated != payload.OrgID {
			a.refuseSessionOrg(w, r, payload, http.StatusConflict, ErrCodeOrgChanged)
			return payload, sessionOrgAnswered
		}
	}
	return payload, sessionOrgServe
}

// statedOrg is the organisation the browser states for r: the header, or —
// on a WebSocket upgrade only, where a browser cannot set a header — the
// query parameter. Two different statements are no statement (ok false).
func (a *Auth) statedOrg(r *http.Request) (string, bool) {
	header := r.Header.Get(a.cfg.SessionOrg.Header)
	if !isWebSocketUpgrade(r) {
		return header, header != ""
	}
	query := r.URL.Query().Get(a.cfg.SessionOrg.QueryParam)
	switch {
	case header != "" && query != "" && header != query:
		return "", false
	case header != "":
		return header, true
	default:
		return query, query != ""
	}
}

func isWebSocketUpgrade(r *http.Request) bool {
	return headerValuesHaveToken(r.Header.Values("Upgrade"), "websocket") &&
		headerValuesHaveToken(r.Header.Values("Connection"), "upgrade")
}

// headerValuesHaveToken reads every line of a list-valued header as tokens.
func headerValuesHaveToken(lines []string, token string) bool {
	for _, v := range lines {
		if headerHasToken(v, token) {
			return true
		}
	}
	return false
}

func headerHasToken(v, token string) bool {
	for _, part := range strings.Split(v, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}

// sessionOrgOwnRoute reports whether r is one of the library's own routes
// under the mount LoginPath names. Their handlers read the cookie themselves
// and never the context user, so they are never judged (sign-out must work
// for a session that still has to choose).
func (a *Auth) sessionOrgOwnRoute(r *http.Request) bool {
	if !a.cfg.SessionOrg.Enabled || hasNonCanonicalPath(r) {
		return false
	}
	if mount, ok := strings.CutSuffix(a.cfg.LoginPath, pathLogin); ok {
		for _, own := range a.SkipPaths() {
			if r.URL.Path == mount+own {
				return true
			}
		}
	}
	return false
}

// sessionOrgExemptPath reports whether r is on the application's ExemptPaths:
// neither freshness nor the header is judged there. ⛔ An org-less covered
// session is still never put on the context (see exemptVerdict).
func (a *Auth) sessionOrgExemptPath(r *http.Request) bool {
	if !a.cfg.SessionOrg.Enabled || hasNonCanonicalPath(r) {
		return false
	}
	return matchesAnyRoute(r.URL.Path, a.cfg.SessionOrg.ExemptPaths)
}

// exemptVerdict is the verdict on an ExemptPaths route: served as is, except
// a covered session with no organisation seated, which is served anonymous
// (optional) or answered ORG_CHOICE_REQUIRED — never handed to a handler that
// may read an empty organisation as every tenant.
func (a *Auth) exemptVerdict(w http.ResponseWriter, r *http.Request, payload *sessionPayload, optional bool) (*sessionPayload, sessionOrgVerdict) {
	if payload == nil || payload.So == nil || payload.OrgID != "" {
		return payload, sessionOrgServe
	}
	if optional {
		notePendingSessionOrg(r, choiceRefusal(payload, ""))
		return nil, sessionOrgAnonymous
	}
	a.refuseSessionOrgChoice(w, r, payload, "")
	return payload, sessionOrgAnswered
}

// judgeSessionOrg is the middleware's one entry: own routes pass, exempt
// paths get exemptVerdict, everything else enforceSessionOrg.
func (a *Auth) judgeSessionOrg(w http.ResponseWriter, r *http.Request, payload *sessionPayload, optional bool) (*sessionPayload, sessionOrgVerdict) {
	switch {
	case a.sessionOrgOwnRoute(r):
		return payload, sessionOrgServe
	case a.sessionOrgExemptPath(r):
		return a.exemptVerdict(w, r, payload, optional)
	default:
		return a.enforceSessionOrg(w, r, payload, optional)
	}
}

// SessionOrgRefusal is a refused request: the default JSON body, and what
// SessionOrgConfig.Refuse receives.
type SessionOrgRefusal struct {
	// Status is the HTTP status the answer must carry (409 or 503).
	Status int    `json:"-"`
	Error  string `json:"error"`
	// Code is ErrCodeOrgChanged, ErrCodeOrgChoiceRequired or
	// ErrCodeOrgUnconfirmed.
	Code string `json:"code"`
	// ChooseURL is the backend's choice page, on ErrCodeOrgChoiceRequired
	// (empty when the backend named none).
	ChooseURL string `json:"choose_url,omitempty"`
	// ActiveOrg is the organisation of this sign-in, when one is seated: the
	// page shows its name and offers a reload.
	ActiveOrg *ActiveOrgStatus `json:"active_org,omitempty"`
}

// ActiveOrgStatus names the organisation of the sign-in for a page.
type ActiveOrgStatus struct {
	OrgID     string `json:"org_id"`
	OrgName   string `json:"org_name,omitempty"`
	Revision  int64  `json:"revision,omitempty"`
	ChangeURL string `json:"change_url,omitempty"`
}

func activeOrgStatus(p *sessionPayload) *ActiveOrgStatus {
	if p == nil || p.So == nil || p.OrgID == "" {
		return nil
	}
	out := &ActiveOrgStatus{OrgID: p.OrgID, Revision: p.So.Rev, ChangeURL: p.So.Cu}
	for _, m := range p.Mbs {
		if m.OrgID == p.OrgID {
			out.OrgName = m.OrgName
			break
		}
	}
	return out
}

func (a *Auth) refuseSessionOrg(w http.ResponseWriter, r *http.Request, p *sessionPayload, status int, code string) {
	body := SessionOrgRefusal{Status: status, Code: code, ActiveOrg: activeOrgStatus(p)}
	if status == http.StatusConflict {
		body.Error = msgOrgChanged
	} else {
		body = unconfirmedRefusal(p)
		w.Header().Set(headerRetryAfter, strconv.Itoa(sessionOrgRetryAfterSeconds))
	}
	a.writeSessionOrgRefusal(w, r, p, body)
}

func (a *Auth) refuseSessionOrgChoice(w http.ResponseWriter, r *http.Request, p *sessionPayload, chooseURL string) {
	a.writeSessionOrgRefusal(w, r, p, choiceRefusal(p, chooseURL))
}

// unconfirmedRefusal is the refusal for "the backend could not confirm the
// organisation" (503 ORG_UNCONFIRMED).
func unconfirmedRefusal(p *sessionPayload) SessionOrgRefusal {
	return SessionOrgRefusal{
		Status: http.StatusServiceUnavailable, Error: msgOrgUnconfirmed, Code: ErrCodeOrgUnconfirmed,
		ActiveOrg: activeOrgStatus(p),
	}
}

// choiceRefusal is the refusal for "this session must choose an organisation
// first" (409 ORG_CHOICE_REQUIRED).
func choiceRefusal(p *sessionPayload, chooseURL string) SessionOrgRefusal {
	return SessionOrgRefusal{
		Status: http.StatusConflict, Error: msgOrgChoice, Code: ErrCodeOrgChoiceRequired, ChooseURL: chooseURL,
		ActiveOrg: activeOrgStatus(p),
	}
}

type sessionOrgPendingKey struct{}

// sessionOrgPending is the per-request holder OptionalSession puts on the
// context before it judges, so a request served WITHOUT the session because
// the session must choose (or nothing is seated and the backend is down) can
// say so to the application.
type sessionOrgPending struct {
	refusal *SessionOrgRefusal
}

func withSessionOrgPendingHolder(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), sessionOrgPendingKey{}, &sessionOrgPending{}))
}

func notePendingSessionOrg(r *http.Request, body SessionOrgRefusal) {
	if h, ok := r.Context().Value(sessionOrgPendingKey{}).(*sessionOrgPending); ok {
		h.refusal = &body
	}
}

// SessionOrgPendingFromContext reports whether OptionalSession served this
// request without the session BECAUSE the session cannot be given an
// organisation now: it must choose one first (Code ORG_CHOICE_REQUIRED, with
// ChooseURL when the backend named its page), or nothing is seated and the
// backend did not answer (Code ORG_UNCONFIRMED). The person IS signed in.
//
// ⚠️ An application whose client answers "no session" by sending the browser to
// sign-in must check this first, and answer with its own one page (or, for an
// API call, the refusal) instead: sign-in would land on the choice page again,
// which is the loop the contract forbids.
func SessionOrgPendingFromContext(ctx context.Context) (SessionOrgRefusal, bool) {
	h, ok := ctx.Value(sessionOrgPendingKey{}).(*sessionOrgPending)
	if !ok || h.refusal == nil {
		return SessionOrgRefusal{}, false
	}
	return *h.refusal, true
}

func (a *Auth) writeSessionOrgRefusal(w http.ResponseWriter, r *http.Request, p *sessionPayload, body SessionOrgRefusal) {
	a.logger.Info(logMsgSessionOrgRefused,
		slog.String(logKeyComponent, logComponent),
		slog.String(logKeySub, p.Sub),
		slog.String(logKeySessionOrgCode, body.Code),
		slog.String(logKeyPath, r.URL.Path),
	)
	w.Header().Set(headerCacheControl, cacheControlNoStore)
	if a.cfg.SessionOrg.Refuse != nil {
		a.cfg.SessionOrg.Refuse(w, r, body)
		return
	}
	if wantsBrowser(r) {
		writeSessionOrgPage(w, body)
		return
	}
	writeJSON(w, body.Status, body)
}

// writeSessionOrgPage is the default answer to a browser navigation: ONE page
// with the reason and a link, never a redirect (a redirect to the choice page
// loops for a person who came back without choosing).
func writeSessionOrgPage(w http.ResponseWriter, body SessionOrgRefusal) {
	link := body.ChooseURL
	if link == "" && body.ActiveOrg != nil {
		link = body.ActiveOrg.ChangeURL
	}
	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>")
	b.WriteString(html.EscapeString(body.Code))
	b.WriteString("</title></head><body><p>")
	b.WriteString(html.EscapeString(body.Error))
	b.WriteString("</p>")
	if link != "" {
		b.WriteString(`<p><a href="`)
		b.WriteString(html.EscapeString(link))
		b.WriteString(`">`)
		b.WriteString(html.EscapeString(link))
		b.WriteString("</a></p>")
	}
	b.WriteString("</body></html>")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(body.Status)
	_, _ = io.WriteString(w, b.String())
}

// sessionOrgResult is one shared answer of the backend.
type sessionOrgResult struct {
	outcome  reresolveOutcome
	resolved *User
	at       time.Time
	// cancelled: THIS request stopped waiting (its context ended). That says
	// nothing about the backend, and a write is never let through on it.
	cancelled bool
}

// reusable reports whether a FINISHED answer may serve a request that needs a
// copy at most maxAge old.
//
//   - A failed answer is reused for the retry delay only, whatever the age asked.
//   - ⛔ An answer with nothing chosen is never reused: the person may be choosing
//     right now, and serving the stale "please choose" when they come back is
//     the loop the contract forbids.
//   - Any other answer is reused while it is younger than maxAge.
func (res sessionOrgResult) reusable(age, maxAge time.Duration) bool {
	switch {
	case res.outcome == reresolveSoft:
		return age <= sessionOrgSoftReuse
	case res.resolved != nil && res.resolved.SessionOrg != nil && res.resolved.OrgID == "":
		return false
	default:
		return age <= maxAge
	}
}

type sessionOrgCall struct {
	done chan struct{}
	res  sessionOrgResult
}

// sessionOrgFlights shares one backend call among the requests of one sign-in
// that need it at the same time. ⚠️ A FINISHED answer is reused only while it
// is younger than the age the asking request needs, which is why this is not
// revalFlights: its 10-second retention would let a write be judged on an
// answer older than WriteMaxAge.
type sessionOrgFlights struct {
	mu    sync.Mutex
	calls map[string]*sessionOrgCall
}

func (g *sessionOrgFlights) do(ctx context.Context, key string, now time.Time, maxAge time.Duration, clock func() time.Time, fn func() sessionOrgResult) sessionOrgResult {
	g.mu.Lock()
	if g.calls == nil {
		g.calls = make(map[string]*sessionOrgCall)
	}
	for k, c := range g.calls {
		select {
		case <-c.done:
			if now.Sub(c.res.at) > defaultSessionOrgReadMaxAge {
				delete(g.calls, k)
			}
		default:
		}
	}
	if c, ok := g.calls[key]; ok {
		select {
		case <-c.done:
			// A failed answer (the backend did not answer) is reused for the
			// retry delay whatever the age asked: otherwise, during an outage,
			// every request past its age would wait for the backend's timeout
			// before going on with its copy.
			if c.res.reusable(now.Sub(c.res.at), maxAge) {
				g.mu.Unlock()
				return c.res
			}
		default:
			g.mu.Unlock()
			select {
			case <-c.done:
				// A call asked long before THIS request arrived may answer
				// with a state older than this request may use (a write needs
				// a copy at most WriteMaxAge old): ask again. A failed answer
				// is taken as it is, and a call asked after this request
				// arrived is always young enough, so this ends.
				if c.res.outcome != reresolveSoft && now.Sub(c.res.at) > maxAge {
					return g.do(ctx, key, now, maxAge, clock, fn)
				}
				return c.res
			case <-ctx.Done():
				return sessionOrgResult{outcome: reresolveSoft, at: now, cancelled: true}
			}
		}
	}
	c := &sessionOrgCall{done: make(chan struct{})}
	g.calls[key] = c
	g.mu.Unlock()

	completed := false
	defer func() {
		g.mu.Lock()
		if !completed {
			c.res = sessionOrgResult{outcome: reresolveSoft, at: clock()}
			delete(g.calls, key)
		}
		close(c.done)
		g.mu.Unlock()
	}()
	// A real answer is stamped with when it was ASKED: the backend's state may
	// have moved at any moment during the call, so the start is the honest
	// bound on its age. A FAILED answer is stamped when it came back: it says
	// nothing about the backend's state, and stamping it at the start would
	// make a timed-out call too old to reuse, so during an outage every
	// request would wait for the timeout again.
	asked := clock()
	res := fn()
	res.at = asked
	if res.outcome == reresolveSoft {
		res.at = clock()
	}
	c.res = res
	completed = true
	return res
}

// applyUserMutation persists a consumer's change to the session user. ⛔ On a
// covered session the organisation is the backend's and nothing a consumer
// writes moves it: OrgID and the copy are restored, and a consumer cannot make
// an uncovered session covered either (v0.44.0).
func (a *Auth) applyUserMutation(payload *sessionPayload, user *User) {
	pinnedOrg, pinnedSid := payload.OrgID, payload.Sid
	var pinnedCopy *sessionOrgCopy
	if payload.So != nil {
		snapshot := *payload.So
		pinnedCopy = &snapshot
	}
	payload.fromUser(user)
	if pinnedCopy == nil {
		payload.So = nil
		return
	}
	if payload.OrgID != pinnedOrg {
		a.logger.Warn(logMsgSessionOrgPinned,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeySub, payload.Sub),
		)
	}
	payload.OrgID = pinnedOrg
	payload.So = pinnedCopy
	payload.Sid = pinnedSid
}

// refuseUnseatedSession is the accessors' floor: a covered session with no
// organisation seated is never handed out. With the option on it must choose
// (ErrSessionOrgPending); with the option off nothing can seat one, so it is
// ended, exactly as the middleware ends it (ErrSessionRevoked).
func (a *Auth) refuseUnseatedSession(p *sessionPayload) error {
	if p == nil || p.So == nil || p.OrgID != "" {
		return nil
	}
	if a.cfg.SessionOrg.Enabled {
		return ErrSessionOrgPending
	}
	return ErrSessionRevoked
}
