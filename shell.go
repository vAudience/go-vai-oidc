package vaioidc

// shell.go — the app-switcher contract, v1 (go-vai-oidc#10).
//
// The contract itself is docs/app-switcher-contract.md; these are its Go types, so the
// products that serve it (each product's own BFF, from its own session) encode ONE shape
// instead of one each. It is purely additive: nothing in the library serves it, reads it or
// changes behaviour because of it.
//
// ⚠ THE LIBRARY OWNS THE IDENTITY AND ORG HALVES ONLY, AND THAT SPLIT IS THE DESIGN.
// Identity comes from the ID token and org membership from the UserResolver (obol's
// /identity/ensure), both of which the session already holds, so NewShellContext derives
// them here, once. The APP LIST is not the library's to know: the catalogue of products
// and their public URLs is a deployment fact (the deployment tooling derives it, never the
// product), and whether a product is AVAILABLE to this person is an entitlement fact
// (obol). The serving product passes the finished list in.

import "strings"

// ShellContractVersion is the version of the app-switcher contract these types encode.
// It is an integer that changes only on a breaking change; additive fields never move it
// (docs/app-switcher-contract.md, "Versioning").
const ShellContractVersion = 1

// App availability, as the serving product decided it for this person and active org.
// A consumer MUST treat a value it does not know as ShellAppUnavailable with an unknown
// reason: the vocabulary may grow within v1.
const (
	// ShellAppAvailable — the person can open the app with the active org.
	ShellAppAvailable = "available"
	// ShellAppUnavailable — listed, but the person cannot use it now; Reason says why.
	// Whether unavailable apps are listed at all is the deployment's choice; a producer
	// that hides them simply omits the entry.
	ShellAppUnavailable = "unavailable"
)

// Reasons an app is unavailable. Unknown values mean "unavailable, reason not known".
const (
	// ShellReasonNotEntitled — the active org's plan does not include the app (obol).
	ShellReasonNotEntitled = "not_entitled"
	// ShellReasonRole — the person's role in the active org does not reach the app
	// (for example an administration app meant for org admins and owners only).
	ShellReasonRole = "role"
	// ShellReasonNoOrg — the app needs an active org and the session has none.
	ShellReasonNoOrg = "no_org"
)

// ShellContext is the whole document a product serves for the shared shell.
type ShellContext struct {
	// Version is ShellContractVersion of the producer.
	Version int `json:"version"`
	// Identity is the signed-in person.
	Identity ShellIdentity `json:"identity"`
	// ActiveOrg is the org this session acts in; nil when it has none.
	ActiveOrg *ShellOrg `json:"active_org"`
	// Orgs is every org the session knows the person belongs to, once each, the active one
	// always included; empty only when the session knows no org at all.
	Orgs []ShellOrg `json:"orgs"`
	// Apps is the switcher's list, in display order, as the producer decided it.
	Apps []ShellApp `json:"apps"`
	// CurrentApp is the Key of the app serving this document; NewShellContext sets it to ""
	// when that key is not among Apps.
	CurrentApp string `json:"current_app"`
}

// ShellIdentity is who is signed in. Every field comes from the verified ID token.
type ShellIdentity struct {
	// Sub is the OIDC subject: stable per person, the key a client compares to notice
	// that another person signed in in a second tab (as SessionStatus.Sub).
	Sub string `json:"sub"`
	// Name is the display name ("" when the token has none; the client falls back to Email).
	Name string `json:"name"`
	// Email is the address from the token ("" when the scope was not granted).
	Email string `json:"email"`
	// EmailVerified is the token's email_verified claim (false when absent).
	EmailVerified bool `json:"email_verified"`
	// AvatarURL is the token's standard `picture` claim, present only when the product
	// lists "picture" in Config.ExtraClaims; "" otherwise (the client draws a monogram).
	AvatarURL string `json:"avatar_url,omitempty"`
}

// ShellOrg is one organization the person belongs to.
type ShellOrg struct {
	// ID is the canonical org id.
	ID string `json:"id"`
	// Name is the human-readable name ("" when the resolver gave none; the client shows
	// Slug, then ID — it must not present the ID as a name).
	Name string `json:"name"`
	// Slug is the org's URL-safe slug (may be "").
	Slug string `json:"slug,omitempty"`
	// Role is the person's role in this org (owner, admin, member …; may be "").
	Role string `json:"role,omitempty"`
	// Active marks the org this session acts in (exactly one, or none).
	Active bool `json:"active"`
}

// ShellApp is one row of the switcher.
type ShellApp struct {
	// Key is the product's stable handle (the leftmost label of its public origin, as the
	// deployment derives it: `chat` for chat.example.com).
	Key string `json:"key"`
	// Name is the product's display name, in the deployment's language.
	Name string `json:"name"`
	// URL is the absolute URL that opens the app (its own origin, or its path on a shared
	// app origin). It is a deployment fact; a producer never composes it from a request.
	URL string `json:"url"`
	// Group is an optional grouping label chosen by the deployment (for example "work", "admin").
	Group string `json:"group,omitempty"`
	// State is ShellAppAvailable or ShellAppUnavailable.
	State string `json:"state"`
	// Reason is one of the ShellReason* constants when State is unavailable ("" otherwise).
	Reason string `json:"reason,omitempty"`
}

// pictureClaim is the standard OIDC profile claim for an avatar URL.
const pictureClaim = "picture"

// NewShellContext builds the document from a session's user, the producer's app list and
// the key of the app serving it. The identity and org halves are derived from u alone;
// apps is copied as given (order is the producer's).
//
// Orgs lists each membership once (the first entry for an org id wins), so at most one
// org is active. An active org the memberships do not name is appended, known by its id
// only, so Orgs always includes ActiveOrg. CurrentApp is "" unless it is the Key of an
// entry in apps.
//
// A nil user yields a document with an empty identity and no orgs, which a producer must
// not serve (the endpoint requires a session): it exists so a caller never dereferences nil.
func NewShellContext(u *User, apps []ShellApp, currentApp string) ShellContext {
	c := ShellContext{Version: ShellContractVersion, Orgs: []ShellOrg{}, Apps: []ShellApp{}}
	c.Apps = append(c.Apps, apps...)
	for _, a := range c.Apps {
		if a.Key == currentApp {
			c.CurrentApp = currentApp
			break
		}
	}
	if u == nil {
		return c
	}
	c.Identity = ShellIdentity{Sub: u.Sub, Name: u.Name, Email: u.Email, EmailVerified: u.EmailVerified, AvatarURL: u.Claims[pictureClaim]}
	seen := make(map[string]bool, len(u.Memberships))
	for _, m := range u.Memberships {
		if m.OrgID != "" {
			if seen[m.OrgID] {
				continue
			}
			seen[m.OrgID] = true
		}
		o := ShellOrg{ID: m.OrgID, Name: m.OrgName, Slug: m.OrgSlug, Role: m.Role, Active: m.OrgID != "" && m.OrgID == u.OrgID}
		c.Orgs = append(c.Orgs, o)
		if o.Active {
			active := o
			c.ActiveOrg = &active
		}
	}
	if c.ActiveOrg == nil && u.OrgID != "" {
		// An active org the memberships do not name (a resolver that sets OrgID only): it is
		// still the org this session acts in, but nothing is known about it beyond its id.
		o := ShellOrg{ID: u.OrgID, Active: true}
		c.Orgs = append(c.Orgs, o)
		c.ActiveOrg = &ShellOrg{ID: u.OrgID, Active: true}
	}
	return c
}

// OrgLabel is what a client shows for an org: its name, else its slug, else its id.
func (o ShellOrg) OrgLabel() string {
	if n := strings.TrimSpace(o.Name); n != "" {
		return n
	}
	if o.Slug != "" {
		return o.Slug
	}
	return o.ID
}
