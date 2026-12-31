// Package obolresolver is a reference go-vai-oidc UserResolver adapter
// for vAudience.AI services that delegate identity-to-org resolution to
// the Obol billing service's `POST /api/v1/identity/ensure` endpoint.
//
// It is an optional, vendor-specific example of the generic
// go-vai-oidc UserResolver seam: generic consumers do not need it (Go
// tree-shakes it out; it adds no dependency to the root package). Use
// it as a template for your own resolver, or ignore it entirely.
//
// Wire shape:
//
//	import "github.com/vAudience/go-vai-oidc/obolresolver"
//
//	cfg.UserResolver = obolresolver.New(obolresolver.Config{
//	    BaseURL: os.Getenv("OBOL_URL"),
//	    Client:  charonClient,
//	})
//
// The HTTP client is supplied by the caller (typically charonmw's
// S2S-authenticated client). This package does NOT pull charonmw as
// a transitive dependency — the caller's client implements the
// minimal `HTTPClient` interface defined here. Tests substitute a
// stub.
package obolresolver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	vaioidc "github.com/vAudience/go-vai-oidc"
)

// HTTPClient is the minimal interface obolresolver needs from the
// caller's HTTP client. Compatible with both `*http.Client` (basic
// case; no S2S auth) AND `*charonmw.Client` (production case;
// charon-S2S-authenticated). Only requires Do(req).
type HTTPClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// Config carries the per-call inputs for a New() invocation.
type Config struct {
	// BaseURL is the Obol service base URL, e.g.
	// "http://obol.internal:17350" (typically a cluster-internal
	// address). The resolver POSTs to BaseURL + "/api/v1/identity/ensure".
	BaseURL string

	// Client is the HTTP client to use. Production callers pass a
	// charon-S2S-authenticated client (charonmw.Client); tests pass
	// any HTTPClient impl. Required.
	Client HTTPClient

	// Timeout caps each HTTP call. Default 5s — matches obol's
	// charon.timeout default in its own config (`obol.config.yaml`).
	Timeout time.Duration

	// AllowEmptyMembership, when true, lets a zero-membership
	// response from obol fall through to "user is logged in but has
	// no org". Default false: empty memberships → resolver returns
	// nil error AND nil user, which vai-oidc treats as a rejection
	// (user lands on LogoutRedirect). The strict default matches
	// the spec §5.5 "(nil, nil)" row contract.
	AllowEmptyMembership bool

	// AllowedLandingHosts optionally PINS which hosts a landing redirect may
	// name. Empty — the default — admits any host, provided the URL is a
	// well-formed absolute http/https URL with no embedded credentials.
	//
	// ⚠️ THE THREAT MODEL IS NOT AN OPEN REDIRECT AND SAYING SO IS THE POINT.
	// This value never comes from the browser: it arrives in the body of an
	// authenticated server-to-server response from the obol deployment this
	// resolver was configured to trust. An attacker who can set it already
	// controls the identity backend, i.e. the login itself. So the residual risk
	// is a MISCONFIGURED obol (a wrong `org_ui.public_base_url`), and this field
	// is the mitigation for that — not for a hostile browser.
	//
	// ⚠️ IT MUST NOT DEFAULT TO Config.BaseURL'S HOST, WHICH IS THE OBVIOUS AND
	// WRONG TIGHTENING. BaseURL is how this service DIALS obol and is routinely
	// cluster-internal (`http://obol.<ns>.svc.cluster.local:17350`), while the
	// landing URL is the PUBLIC address a browser must reach
	// (`https://obol.example.com/app/signup`). Those hosts differ by design, so
	// a same-host rule would reject every correct URL and silently disable the
	// feature — the failure would look like obol not serving a decision at all.
	//
	// Comparison is on the URL's host (including port when present), case-folded.
	AllowedLandingHosts []string
}

// IdentityEnsureRequest mirrors obol's
// `internal/obol.handler.identity.go::IdentityEnsureRequest`.
// Subset shape; obol may grow optional fields without breaking this
// resolver.
type IdentityEnsureRequest struct {
	Sub   string `json:"sub"`
	Email string `json:"email,omitempty"`
	Name  string `json:"name,omitempty"`
	// Admission forwards vaioidc.AdmissionFromContext (v0.29.0): why the
	// library asked the resolver. obol >= 3.366.0 (ADR-376) performs its
	// SIGN-IN side effects — the login audit row, the evidence entry, invite
	// acceptance — on a login only, and skips them on a revalidation. Omitted
	// when the context carries no kind (a resolver called by the consumer's own
	// code), which obol reads as it always has. An older obol's decoder ignores
	// the unknown field, so sending it is safe ahead of the obol rollout.
	Admission vaioidc.Admission `json:"admission,omitempty"`
	// EmailVerified forwards vaioidc.User.EmailVerified — the identity
	// provider's `email_verified` claim (v0.36.0, obol#497, obol ADR-502).
	// obol >= 3.498.0 auto-accepts pending org invitations at ensure ONLY when
	// this is present and true: an invitation is a grant keyed on the ADDRESS,
	// so an unverified address (or an nOAuth-style IdP that lets a user claim
	// any email) must not take it. ⚠️ Never defaulted to true — it is exactly
	// the token's claim, and a session minted before v0.24.0 decodes false.
	// Sent explicitly (no omitempty) so "the IdP said unverified" reaches obol
	// as false rather than looking like a pre-v0.36.0 caller; obol treats false
	// and absent alike (fail closed). An older obol's decoder ignores the field.
	EmailVerified bool `json:"email_verified"`
	// SessionID is the sign-in's id (the verified ID token's `sid`), sent ONLY
	// when the library enforces the one-organisation contract
	// (vaioidc.SessionOrgRequested, go-vai-oidc v0.44.0) and the token carried
	// one. ⛔ Never a made-up value: without it the backend gives today's
	// answer. Absent on the wire otherwise, so an older backend sees nothing new.
	SessionID string `json:"session_id,omitempty"`
}

// IdentityEnsureActiveOrg is the backend's answer about the organisation chosen
// for the sign-in named by session_id.
type IdentityEnsureActiveOrg struct {
	OrgID    string `json:"org_id"`
	Revision int64  `json:"revision"`
	// ChangeURL is the backend's page where the organisation is changed. It
	// is admitted like a landing URL (absolute http/https, no credentials, the
	// pinned hosts when configured); one that fails is dropped, never followed.
	ChangeURL string `json:"change_url,omitempty"`
}

// IdentityEnsureMembership mirrors obol's per-membership response
// row.
type IdentityEnsureMembership struct {
	OrgID   string `json:"org_id"`
	OrgName string `json:"org_name,omitempty"`
	OrgSlug string `json:"org_slug,omitempty"`
	Role    string `json:"role,omitempty"`
	// TeamIDs are the user's active teams within this org. Obol emits the field
	// unconditionally (never omitempty) from the release that added it, so an
	// absent key here means an OLDER obol rather than a user with no teams — the
	// two decode the same into a nil slice, which is why no consumer may read nil
	// as an authoritative "no teams".
	TeamIDs []string `json:"team_ids,omitempty"`
	// SecurityOfficer is obol's per-membership information-security-officer
	// designation (obol 3.495.0, obol#485). An older obol omits the key, which
	// decodes to false: the designation fails CLOSED.
	SecurityOfficer bool `json:"security_officer,omitempty"`
}

// IdentityEnsureLanding mirrors obol's landing DECISION (obol 3.185.0 /
// ADR-199). Absent on an older obol, which is why the field below is a pointer:
// "obol has no opinion" and "obol says ready" must not decode to the same
// value, because the safe reading of the two differs.
type IdentityEnsureLanding struct {
	Decision   string `json:"decision"`
	LandingURL string `json:"landing_url"`
}

// IdentityEnsureResponse is the shape obol returns from the
// `/identity/ensure` endpoint.
type IdentityEnsureResponse struct {
	UserID      string                     `json:"user_id"`
	Memberships []IdentityEnsureMembership `json:"memberships"`
	Landing     *IdentityEnsureLanding     `json:"landing"`
	// ActiveOrg is kept RAW because absent and null mean different things:
	// absent = the person is not covered (today's path), null = covered and
	// nothing chosen (the backend's choice page), an object = the choice.
	ActiveOrg json.RawMessage `json:"active_org,omitempty"`
}

// obolEnvelope wraps every obol response. We only consult Data +
// Error; meta is opaque.
type obolEnvelope struct {
	Data  json.RawMessage `json:"data"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// New returns a vai-oidc UserResolver that calls obol's
// `POST /api/v1/identity/ensure` to resolve the user's org
// membership. The resolver:
//
//  1. Issues a POST with {sub, email, name} from the OIDC user, plus
//     `admission` ("login" | "revalidation", v0.29.0) when the library
//     built ctx: obol >= 3.366.0 skips its sign-in side effects on a
//     revalidation; an older obol ignores the field.
//  2. Surfaces the FULL membership set on user.Memberships (v0.14.0)
//     so a multi-org consumer can render a picker; sets user.OrgID =
//     memberships[0].org_id as the backward-compatible default active
//     org. The consumer commits a different pick via
//     `vaioidc.Auth.UpdateSession()` (spec §5.4).
//
// On failure paths:
//   - HTTP-transport / 5xx / non-2xx → returns wrapped error;
//     vai-oidc redirects user to LogoutRedirect with a Warn log.
//   - Empty memberships AND a landing that will REDIRECT (a redirect
//     decision whose URL survived admission) → (user, nil) with OrgID
//     unset; the callback sends the browser to the landing URL (v0.18.0,
//     tightened in v0.23.1 — see the arm itself).
//   - Empty memberships, no redirecting landing, AND
//     AllowEmptyMembership=false →
//     (nil, nil) which vai-oidc treats as a rejection (per spec).
//   - Empty memberships AND AllowEmptyMembership=true →
//     (user, nil) with OrgID unset (consumer decides).
//
// Returns a no-op resolver (never called) when cfg.BaseURL is empty
// — caller can wire it unconditionally without nil-checks.
func New(cfg Config) vaioidc.UserResolver {
	if cfg.BaseURL == "" {
		return nil
	}
	if cfg.Client == nil {
		// Defensive: a misconfigured caller would otherwise crash on
		// the first request. Return a resolver that always errors
		// loudly instead.
		return func(_ context.Context, _ *vaioidc.User) (*vaioidc.User, error) {
			return nil, errors.New("obolresolver: Config.Client is nil — supply a charonmw.Client or *http.Client")
		}
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	endpoint := strings.TrimRight(cfg.BaseURL, "/") + "/api/v1/identity/ensure"
	allowEmpty := cfg.AllowEmptyMembership
	allowedHosts := normalizeHosts(cfg.AllowedLandingHosts)

	return func(ctx context.Context, user *vaioidc.User) (*vaioidc.User, error) {
		if user == nil {
			return nil, errors.New("obolresolver: user is nil")
		}
		sessionID := ""
		if vaioidc.SessionOrgRequested(ctx) {
			sessionID = user.SessionID
		}
		body, mErr := json.Marshal(IdentityEnsureRequest{
			Sub:   user.Sub,
			Email: user.Email,
			Name:  user.Name,
			// "" (omitted) unless the library built ctx — see the field.
			Admission: vaioidc.AdmissionFromContext(ctx),
			// The token's claim, never a default — see the field.
			EmailVerified: user.EmailVerified,
			SessionID:     sessionID,
		})
		if mErr != nil {
			return nil, fmt.Errorf("obolresolver: marshal request: %w", mErr)
		}

		callCtx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		req, rerr := http.NewRequestWithContext(callCtx, http.MethodPost, endpoint, bytes.NewReader(body))
		if rerr != nil {
			return nil, fmt.Errorf("obolresolver: build request: %w", rerr)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		// ⚠️ THIS HEADER CLOSES A MEASUREMENT GAP THAT ONLY THIS FILE COULD CLOSE
		// (obol ADR-194 D5). obol counts which client contract each consumer runs
		// on `obl_consumer_sdk_total{service_id,sdk_contract}`, and that rail had
		// an irreducible `absent` floor because THIS module hand-builds its
		// request and carried no version header on any released version — so a
		// share of `absent` belonged to a shared dependency that no consumer could
		// fix by pinning a newer obol SDK. Measured on styx before this change:
		// `atl` read `identity.write` 1,329 against `absent` 1,672.
		//
		// It reports THIS MODULE's version, deliberately, and not a value the
		// consumer supplies: the question obol is asking is which code composed
		// the request, and that is this file.
		req.Header.Set(headerObolClientVersion, ClientVersion)

		resp, doErr := cfg.Client.Do(req)
		if doErr != nil {
			return nil, fmt.Errorf("obolresolver: %s: %w", endpoint, doErr)
		}
		defer func() { _, _ = io.Copy(io.Discard, resp.Body); _ = resp.Body.Close() }()

		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		if readErr != nil {
			return nil, fmt.Errorf("obolresolver: read response: %w", readErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("obolresolver: %s returned %d: %s",
				endpoint, resp.StatusCode, truncate(string(respBody), 200))
		}

		// Parse envelope. Obol always wraps responses in {"data": ..., "error": ...}.
		var env obolEnvelope
		if jerr := json.Unmarshal(respBody, &env); jerr != nil {
			return nil, fmt.Errorf("obolresolver: parse envelope: %w (body: %s)",
				jerr, truncate(string(respBody), 200))
		}
		if env.Error != nil {
			return nil, fmt.Errorf("obolresolver: obol error %s — %s",
				env.Error.Code, env.Error.Message)
		}

		var inner IdentityEnsureResponse
		if jerr := json.Unmarshal(env.Data, &inner); jerr != nil {
			return nil, fmt.Errorf("obolresolver: parse data: %w", jerr)
		}

		landing := admitLanding(inner.Landing, allowedHosts)
		sessionOrg, soErr := decodeActiveOrg(inner.ActiveOrg, sessionID != "", allowedHosts)
		if soErr != nil {
			return nil, soErr
		}
		// The library applies the contract (vaioidc.admitSessionOrg): a chosen
		// organisation becomes OrgID; none chosen seats none, never the first
		// membership. Set before every return below.
		user.SessionOrg = sessionOrg

		if len(inner.Memberships) == 0 {
			// ⚠️ A LANDING DECISION MAKES AllowEmptyMembership IRRELEVANT, AND THAT
			// IS THE WHOLE BEHAVIOURAL CHANGE OF v0.18.0. Before it, the two
			// available answers for a person obol placed in no organization were
			// "silently adopt whatever came first" and "bounce them to a logout
			// page" — and NEITHER IS ONBOARDING. A backend that has decided this
			// person needs onboarding has told us they are a legitimate,
			// authenticated human at the start of a flow, so rejecting the login
			// would discard the one instruction we asked for.
			//
			// The flag survives for consumers with a custom resolver or an older
			// obol, where it still decides. It just stops deciding a human's fate
			// whenever a decision is present THAT THE CALLBACK WILL FOLLOW.
			//
			// ⛔ THE EMPTY SET IS ADMITTED ONLY BECAUSE THE BROWSER IS ABOUT TO
			// LEAVE FOR THE BACKEND'S FUNNEL (v0.23.1). Until then any non-nil
			// landing admitted it — including one whose URL admitLanding had just
			// CLEARED (a host outside AllowedLandingHosts, a bad scheme, userinfo)
			// and one whose decision never redirects (`ready`, or a value this
			// version does not know). RedirectTarget then answered false and the
			// login finished on the consumer's own destination with OrgID == "",
			// an org-less session that several fleet services read as ALL
			// TENANTS. A landing that cannot redirect is not an instruction the
			// consumer can follow, so it decides nothing and the pre-v0.18.0
			// contract (the flag, else reject) applies unchanged.
			if _, redirects := landing.RedirectTarget(); redirects {
				user.Landing = landing
				return user, nil
			}
			if allowEmpty {
				user.Landing = landing
				return user, nil
			}
			// Empty membership → reject (per spec §5.5).
			return nil, nil
		}

		// Surface the FULL membership set to the consumer (v0.14.0) so a
		// multi-org user can be offered an org picker instead of silently
		// inheriting the first org. OrgID still defaults to the first
		// membership for backward compatibility: single-org consumers and
		// consumers that ignore User.Memberships behave exactly as before;
		// a multi-org-aware consumer reads len(user.Memberships) > 1 and
		// calls Auth.UpdateSession() once the user picks.
		user.Memberships = toVaiMemberships(inner.Memberships)
		user.OrgID = inner.Memberships[0].OrgID
		// ⚠️ OrgID IS STILL SET, IN EVERY ARM, INCLUDING `org_selection`, AND
		// REMOVING THAT IS THE MOST TEMPTING WRONG CHANGE HERE. obol fills the
		// org id alongside the decision on purpose: several services in the fleet
		// read an EMPTY org id as *all tenants*, so a consumer that ignores
		// `landing` must degrade to the previous behaviour and never to a
		// cross-tenant read. That is also what lets the fleet adopt this in any
		// order. The decision travels BESIDE the default pick; it does not
		// replace it.
		user.Landing = landing
		return user, nil
	}
}

// toVaiMemberships maps obol's per-row membership shape to the public
// vaioidc.Membership type carried on User (and persisted in the session).
func toVaiMemberships(in []IdentityEnsureMembership) []vaioidc.Membership {
	if len(in) == 0 {
		return nil
	}
	out := make([]vaioidc.Membership, 0, len(in))
	for _, m := range in {
		out = append(out, vaioidc.Membership{
			OrgID:           m.OrgID,
			OrgName:         m.OrgName,
			OrgSlug:         m.OrgSlug,
			Role:            m.Role,
			TeamIDs:         m.TeamIDs,
			SecurityOfficer: m.SecurityOfficer,
		})
	}
	return out
}

// truncate caps log-friendly error messages.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// ---------------------------------------------------------------------------
// The landing decision: admission, and why it is validated HERE.
// ---------------------------------------------------------------------------

// headerObolClientVersion is the header obol reads to learn which client
// contract a consumer runs. It is the same header `pkg/oblclient` sends, on
// purpose: obol bounds the value into a closed vocabulary and a second header
// name would give it two populations to reconcile.
const headerObolClientVersion = "X-Obol-Client-Version"

// ClientVersion is the version this module reports to obol.
//
// ⚠️ IT IS THIS MODULE'S VERSION AND NOT THE obol SDK'S. `go-vai-oidc` cannot
// depend on `pkg/oblclient` — that package lives in obol's nested module, and
// this module is a dependency of services still frozen on obol's PRE-SPLIT root
// module, which cannot carry it at all. So the honest answer to "which code
// composed this request" is a version string this file owns, and it must be
// bumped with versions.yaml (TestClientVersionMatchesTheManifest pins it).
const ClientVersion = "go-vai-oidc/0.44.1"

// admitLanding turns obol's landing object into a value the callback may act
// on, or nil.
//
// ⚠️ VALIDATION LIVES HERE RATHER THAN IN auth.go, AND THAT SPLIT IS THE
// SECURITY ARGUMENT. `auth.go`'s isValidRedirect enforces a SAME-ORIGIN RELATIVE
// PATH, because the value it guards comes from the BROWSER (`/auth/login?redirect=…`).
// A landing URL is the opposite kind of value: it is absolute and cross-origin
// BY CONSTRUCTION — obol is on another host — and it arrives in the body of an
// authenticated server-to-server response. Running it through isValidRedirect
// would reject every correct URL; running it through nothing would let a
// misconfigured backend point a browser anywhere. So the resolver, which is the
// only component that knows it is talking to obol, admits it.
//
// What is checked, and what each check is for:
//
//   - a decision that wants no redirect (`ready`, or one this version does not
//     know) keeps its URL out of the callback entirely, so a future decision
//     name cannot move a user by accident;
//   - the URL must PARSE as an absolute http/https URL with a host, which is
//     what excludes `javascript:`, `data:` and protocol-relative forms — the
//     actual redirect-abuse class;
//   - it must carry no embedded credentials (`user:pass@`), which is the
//     phishing form of a legitimate-looking URL;
//   - and, when the deployment pinned hosts, the host must be one of them.
//
// A rejected URL does NOT reject the login: the landing object is returned with
// its URL cleared, so the decision still reaches the consumer (which may want to
// display something) while RedirectTarget answers false and the login finishes
// where it would have before.
func admitLanding(in *IdentityEnsureLanding, allowedHosts []string) *vaioidc.Landing {
	if in == nil {
		return nil
	}
	out := &vaioidc.Landing{Decision: in.Decision}
	if in.LandingURL == "" {
		return out
	}
	// Only the arms that actually redirect are worth validating; for anything
	// else the URL is not carried at all. The list is vaioidc's, shared with
	// Landing.RedirectTarget, so admission and redirection cannot drift apart.
	if !vaioidc.LandingDecisionRedirects(in.Decision) {
		return out
	}
	out.URL = admitURL(in.LandingURL, allowedHosts)
	return out
}

// admitURL returns raw when it is an absolute http/https URL with a host, no
// embedded credentials and, when hosts are pinned, a pinned host; else "".
// One admission for every backend-supplied address a browser may be sent to.
func admitURL(raw string, allowedHosts []string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS {
		return ""
	}
	if u.Host == "" || u.User != nil {
		return ""
	}
	if len(allowedHosts) > 0 && !hostAllowed(u.Host, allowedHosts) {
		return ""
	}
	return raw
}

const (
	schemeHTTP  = "http"
	schemeHTTPS = "https"
)

// normalizeHosts case-folds the configured allow-list once, at construction,
// so the per-request check is a plain comparison.
func normalizeHosts(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, h := range in {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func hostAllowed(host string, allowed []string) bool {
	host = strings.ToLower(host)
	for _, a := range allowed {
		if host == a {
			return true
		}
	}
	return false
}

// decodeActiveOrg reads the backend's `active_org`. It is honoured only when a
// session id was SENT: an answer about a sign-in nobody asked about is ignored,
// so the field can never switch on the contract by itself.
func decodeActiveOrg(raw json.RawMessage, asked bool, allowedHosts []string) (*vaioidc.SessionOrg, error) {
	if !asked || len(raw) == 0 {
		return nil, nil
	}
	if string(bytes.TrimSpace(raw)) == "null" {
		return &vaioidc.SessionOrg{}, nil
	}
	var ao IdentityEnsureActiveOrg
	if err := json.Unmarshal(raw, &ao); err != nil {
		return nil, fmt.Errorf("obolresolver: parse active_org: %w", err)
	}
	if ao.OrgID == "" {
		return nil, errors.New("obolresolver: active_org names no org_id")
	}
	return &vaioidc.SessionOrg{OrgID: ao.OrgID, Revision: ao.Revision, ChangeURL: admitURL(ao.ChangeURL, allowedHosts)}, nil
}
