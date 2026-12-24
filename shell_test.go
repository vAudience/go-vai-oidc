package vaioidc

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewShellContext(t *testing.T) {
	apps := []ShellApp{
		{Key: "chat", Name: "Chat", URL: "https://chat.example.com", State: ShellAppAvailable},
		{Key: "admin", Name: "Administration", URL: "https://app.example.com/admin", Group: "admin", State: ShellAppUnavailable, Reason: ShellReasonRole},
	}
	tests := []struct {
		name       string
		user       *User
		wantActive *ShellOrg
		wantOrgs   []ShellOrg
		wantIdent  ShellIdentity
	}{
		{
			name: "multi-org user: every membership listed, the session's OrgID is the active one",
			user: &User{
				Sub: "s1", Name: "Ada", Email: "ada@example.com", EmailVerified: true, OrgID: "o2",
				Claims: map[string]string{"picture": "https://img.example.com/a.png"},
				Memberships: []Membership{
					{OrgID: "o1", OrgName: "Alpha", OrgSlug: "alpha", Role: "member"},
					{OrgID: "o2", OrgName: "Beta", OrgSlug: "beta", Role: "owner", TeamIDs: []string{"t1"}, SecurityOfficer: true},
				},
			},
			wantIdent:  ShellIdentity{Sub: "s1", Name: "Ada", Email: "ada@example.com", EmailVerified: true, AvatarURL: "https://img.example.com/a.png"},
			wantActive: &ShellOrg{ID: "o2", Name: "Beta", Slug: "beta", Role: "owner", Active: true},
			wantOrgs: []ShellOrg{
				{ID: "o1", Name: "Alpha", Slug: "alpha", Role: "member"},
				{ID: "o2", Name: "Beta", Slug: "beta", Role: "owner", Active: true},
			},
		},
		{
			name:       "a resolver that sets OrgID only: the active org is known by id, no org list is invented",
			user:       &User{Sub: "s2", OrgID: "o9"},
			wantIdent:  ShellIdentity{Sub: "s2"},
			wantActive: &ShellOrg{ID: "o9", Active: true},
			wantOrgs:   []ShellOrg{},
		},
		{
			name:      "no org at all (an org-blind product, a login before onboarding): no active org, empty list",
			user:      &User{Sub: "s3", Email: "x@example.com"},
			wantIdent: ShellIdentity{Sub: "s3", Email: "x@example.com"},
			wantOrgs:  []ShellOrg{},
		},
		{
			name:       "an OrgID outside the memberships: memberships listed, none active, the id still active",
			user:       &User{Sub: "s4", OrgID: "o7", Memberships: []Membership{{OrgID: "o1", OrgName: "Alpha"}}},
			wantIdent:  ShellIdentity{Sub: "s4"},
			wantActive: &ShellOrg{ID: "o7", Active: true},
			wantOrgs:   []ShellOrg{{ID: "o1", Name: "Alpha"}},
		},
		{
			name:      "an empty membership id never matches an empty OrgID",
			user:      &User{Sub: "s5", Memberships: []Membership{{OrgName: "Nameless"}}},
			wantIdent: ShellIdentity{Sub: "s5"},
			wantOrgs:  []ShellOrg{{Name: "Nameless"}},
		},
		{
			name:     "nil user: no identity, no orgs, never a panic",
			user:     nil,
			wantOrgs: []ShellOrg{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := NewShellContext(tc.user, apps, "chat")
			assert.Equal(t, ShellContractVersion, c.Version)
			assert.Equal(t, tc.wantIdent, c.Identity)
			assert.Equal(t, tc.wantActive, c.ActiveOrg)
			assert.Equal(t, tc.wantOrgs, c.Orgs)
			assert.Equal(t, apps, c.Apps)
			assert.Equal(t, "chat", c.CurrentApp)
		})
	}
}

// The document is the producer's: changing the caller's slice afterwards does not change it,
// and the active org is a copy, not an alias into Orgs.
func TestNewShellContextCopies(t *testing.T) {
	apps := []ShellApp{{Key: "chat", State: ShellAppAvailable}}
	u := &User{Sub: "s", OrgID: "o1", Memberships: []Membership{{OrgID: "o1", OrgName: "Alpha"}}}
	c := NewShellContext(u, apps, "chat")
	apps[0].Key = "changed"
	c.Orgs[0].Name = "changed"
	assert.Equal(t, "chat", c.Apps[0].Key)
	assert.Equal(t, "Alpha", c.ActiveOrg.Name)
}

// The wire shape is the contract (docs/app-switcher-contract.md): field names, the explicit
// null for no active org, and empty arrays (never null) for orgs and apps.
func TestShellContextWireShape(t *testing.T) {
	b, err := json.Marshal(NewShellContext(&User{Sub: "s"}, nil, ""))
	require.NoError(t, err)
	assert.JSONEq(t, `{"version":1,"identity":{"sub":"s","name":"","email":"","email_verified":false},"active_org":null,"orgs":[],"apps":[],"current_app":""}`, string(b))

	b, err = json.Marshal(ShellApp{Key: "k", Name: "N", URL: "https://k.example.com", State: ShellAppUnavailable, Reason: ShellReasonNotEntitled, Group: "work"})
	require.NoError(t, err)
	assert.JSONEq(t, `{"key":"k","name":"N","url":"https://k.example.com","group":"work","state":"unavailable","reason":"not_entitled"}`, string(b))

	b, err = json.Marshal(ShellOrg{ID: "o", Active: true})
	require.NoError(t, err)
	assert.JSONEq(t, `{"id":"o","name":"","active":true}`, string(b))
}

func TestShellOrgLabel(t *testing.T) {
	tests := []struct {
		org  ShellOrg
		want string
	}{
		{ShellOrg{ID: "o", Slug: "s", Name: "Name"}, "Name"},
		{ShellOrg{ID: "o", Slug: "s", Name: "  "}, "s"},
		{ShellOrg{ID: "o"}, "o"},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, tc.org.OrgLabel())
	}
}

// The document names every field of the Go types, so the two cannot drift: a field added
// here without a row in the contract fails.
func TestShellContractDocNamesEveryField(t *testing.T) {
	doc, err := os.ReadFile("docs/app-switcher-contract.md")
	require.NoError(t, err)
	for _, v := range []any{ShellContext{}, ShellIdentity{}, ShellOrg{}, ShellApp{}} {
		b, err := json.Marshal(v)
		require.NoError(t, err)
		var m map[string]any
		require.NoError(t, json.Unmarshal(b, &m))
		for k := range m {
			assert.Truef(t, strings.Contains(string(doc), "`"+k+"`"), "docs/app-switcher-contract.md does not name field %q", k)
		}
	}
	for _, k := range []string{"avatar_url", "slug", "role", "group", "reason"} { // omitempty fields
		assert.Truef(t, strings.Contains(string(doc), "`"+k+"`"), "docs/app-switcher-contract.md does not name field %q", k)
	}
	for _, v := range []string{ShellAppAvailable, ShellAppUnavailable, ShellReasonNotEntitled, ShellReasonRole, ShellReasonNoOrg} {
		assert.Truef(t, strings.Contains(string(doc), "`"+v+"`"), "docs/app-switcher-contract.md does not name value %q", v)
	}
}
