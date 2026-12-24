package vaioidc

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"strconv"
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
			name:       "a resolver that sets OrgID only: the active org is known by id and is the one org listed",
			user:       &User{Sub: "s2", OrgID: "o9"},
			wantIdent:  ShellIdentity{Sub: "s2"},
			wantActive: &ShellOrg{ID: "o9", Active: true},
			wantOrgs:   []ShellOrg{{ID: "o9", Active: true}},
		},
		{
			name:      "no org at all (an org-blind product, a login before onboarding): no active org, empty list",
			user:      &User{Sub: "s3", Email: "x@example.com"},
			wantIdent: ShellIdentity{Sub: "s3", Email: "x@example.com"},
			wantOrgs:  []ShellOrg{},
		},
		{
			name:       "an OrgID outside the memberships: memberships listed, the active org appended by id",
			user:       &User{Sub: "s4", OrgID: "o7", Memberships: []Membership{{OrgID: "o1", OrgName: "Alpha"}}},
			wantIdent:  ShellIdentity{Sub: "s4"},
			wantActive: &ShellOrg{ID: "o7", Active: true},
			wantOrgs:   []ShellOrg{{ID: "o1", Name: "Alpha"}, {ID: "o7", Active: true}},
		},
		{
			name: "a membership listed twice appears once, so at most one org is active",
			user: &User{Sub: "s6", OrgID: "o2", Memberships: []Membership{
				{OrgID: "o2", OrgName: "Beta", Role: "owner"},
				{OrgID: "o1", OrgName: "Alpha"},
				{OrgID: "o2", OrgName: "Beta (again)", Role: "member"},
			}},
			wantIdent:  ShellIdentity{Sub: "s6"},
			wantActive: &ShellOrg{ID: "o2", Name: "Beta", Role: "owner", Active: true},
			wantOrgs:   []ShellOrg{{ID: "o2", Name: "Beta", Role: "owner", Active: true}, {ID: "o1", Name: "Alpha"}},
		},
		{
			name:      "memberships without an id are each kept: only real ids are deduplicated",
			user:      &User{Sub: "s7", Memberships: []Membership{{OrgName: "One"}, {OrgName: "Two"}}},
			wantIdent: ShellIdentity{Sub: "s7"},
			wantOrgs:  []ShellOrg{{Name: "One"}, {Name: "Two"}},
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

	b, err = json.Marshal(ShellApp{Key: "k", Name: "N", URL: "https://k.example.com", State: ShellAppAvailable})
	require.NoError(t, err)
	assert.JSONEq(t, `{"key":"k","name":"N","url":"https://k.example.com","state":"available"}`, string(b), "group and reason are omitted when empty")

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

func TestNewShellContextCurrentApp(t *testing.T) {
	apps := []ShellApp{{Key: "chat", State: ShellAppAvailable}, {Key: "admin", State: ShellAppUnavailable}}
	tests := []struct {
		name    string
		apps    []ShellApp
		current string
		want    string
	}{
		{"a key among the apps is kept", apps, "admin", "admin"},
		{"a key not among the apps becomes empty", apps, "other", ""},
		{"an empty key stays empty", apps, "", ""},
		{"no apps: always empty", nil, "chat", ""},
		{"an app with an empty key never matches an empty current key", []ShellApp{{State: ShellAppAvailable}}, "", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, NewShellContext(&User{Sub: "s"}, tc.apps, tc.current).CurrentApp)
		})
	}
}

// Every field filled in: a renamed JSON tag, a dropped field or a new one breaks this.
func TestShellContextWireShapeGolden(t *testing.T) {
	u := &User{
		Sub: "s1", Name: "Ada", Email: "ada@example.com", EmailVerified: true, OrgID: "o2",
		Claims: map[string]string{"picture": "https://img.example.com/a.png"},
		Memberships: []Membership{
			{OrgID: "o1", OrgName: "Alpha", OrgSlug: "alpha", Role: "member"},
			{OrgID: "o2", OrgName: "Beta", OrgSlug: "beta", Role: "owner"},
		},
	}
	apps := []ShellApp{
		{Key: "chat", Name: "Chat", URL: "https://chat.example.com", Group: "work", State: ShellAppAvailable},
		{Key: "admin", Name: "Administration", URL: "https://app.example.com/admin", Group: "admin", State: ShellAppUnavailable, Reason: ShellReasonRole},
	}
	b, err := json.Marshal(NewShellContext(u, apps, "chat"))
	require.NoError(t, err)
	assert.JSONEq(t, `{
		"version": 1,
		"identity": {"sub": "s1", "name": "Ada", "email": "ada@example.com", "email_verified": true,
			"avatar_url": "https://img.example.com/a.png"},
		"active_org": {"id": "o2", "name": "Beta", "slug": "beta", "role": "owner", "active": true},
		"orgs": [
			{"id": "o1", "name": "Alpha", "slug": "alpha", "role": "member", "active": false},
			{"id": "o2", "name": "Beta", "slug": "beta", "role": "owner", "active": true}
		],
		"apps": [
			{"key": "chat", "name": "Chat", "url": "https://chat.example.com", "group": "work", "state": "available"},
			{"key": "admin", "name": "Administration", "url": "https://app.example.com/admin", "group": "admin",
				"state": "unavailable", "reason": "role"}
		],
		"current_app": "chat"
	}`, string(b))
}

// shellDocSections maps each type to the heading of its own section in the contract.
var shellDocSections = map[reflect.Type]string{
	reflect.TypeOf(ShellContext{}):  "### `ShellContext`",
	reflect.TypeOf(ShellIdentity{}): "### `identity`",
	reflect.TypeOf(ShellOrg{}):      "### `active_org` and `orgs[]`",
	reflect.TypeOf(ShellApp{}):      "### `apps[]`",
}

// docSection returns the body of the section whose heading line starts with heading
// (followed by the line end or a ":" subtitle), up to the next heading of any level.
func docSection(t *testing.T, doc, heading string) string {
	t.Helper()
	start := -1
	for _, suffix := range []string{"\n", ":"} {
		if i := strings.Index(doc, "\n"+heading+suffix); i >= 0 {
			start = i + 1
			break
		}
	}
	require.GreaterOrEqualf(t, start, 0, "docs/app-switcher-contract.md has no section %q", heading)
	rest := doc[start:]
	rest = rest[strings.Index(rest, "\n"):]
	if j := strings.Index(rest, "\n#"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

// The document names every field of the Go types as a table row in that type's own section,
// and every state and reason value, so the two cannot drift. The tags are read by reflection
// (omitempty fields included) and the constants from shell.go's source, so a new field, a
// renamed tag or a new constant fails until the contract names it.
func TestShellContractDocNamesEveryField(t *testing.T) {
	raw, err := os.ReadFile("docs/app-switcher-contract.md")
	require.NoError(t, err)
	doc := string(raw)
	for typ, heading := range shellDocSections {
		section := docSection(t, doc, heading)
		require.Positive(t, typ.NumField())
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			require.NotEmptyf(t, tag, "%s.%s has no JSON name", typ.Name(), f.Name)
			require.NotEqualf(t, "-", tag, "%s.%s: the contract has no hidden fields", typ.Name(), f.Name)
			assert.Truef(t, strings.Contains(section, "\n| `"+tag+"` |"),
				"docs/app-switcher-contract.md section %q has no table row for %s.%s (`%s`)", heading, typ.Name(), f.Name, tag)
		}
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "shell.go", nil, 0)
	require.NoError(t, err)
	apps := docSection(t, doc, shellDocSections[reflect.TypeOf(ShellApp{})])
	var values int
	for _, d := range file.Decls {
		g, ok := d.(*ast.GenDecl)
		if !ok || g.Tok != token.CONST {
			continue
		}
		for _, spec := range g.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if !strings.HasPrefix(n.Name, "ShellApp") && !strings.HasPrefix(n.Name, "ShellReason") {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				require.Truef(t, ok && lit.Kind == token.STRING, "%s must be a string literal", n.Name)
				v, err := strconv.Unquote(lit.Value)
				require.NoError(t, err)
				values++
				assert.Truef(t, strings.Contains(apps, "`"+v+"`"),
					"docs/app-switcher-contract.md section `apps[]` does not name %s (%q)", n.Name, v)
			}
		}
	}
	assert.Equal(t, 5, values, "the ShellApp*/ShellReason* constants changed: update this count with the contract")
}
