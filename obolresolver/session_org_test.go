package obolresolver

// session_org_test.go — v0.44.0: one sign-in, one organisation. The resolver
// forwards the sign-in's id only when the library enforces the contract, and
// reads `active_org` keeping absent, null and an object apart.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	vaioidc "github.com/vAudience/go-vai-oidc"
)

const (
	soTestSid    = "sid-xyz"
	soTestOrgA   = "org-a"
	soTestOrgB   = "org-b"
	soTestChoose = "https://id.example/app/choose"
	soTwoOrgs    = `"memberships":[{"org_id":"org-a"},{"org_id":"org-b"}]`
)

// soServer answers ensure with data and records the raw request body.
func soServer(t *testing.T, data string, body *map[string]json.RawMessage) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if body != nil {
			*body = map[string]json.RawMessage{}
			if err := json.Unmarshal(raw, body); err != nil {
				t.Errorf("body parse: %v", err)
			}
		}
		_, _ = io.WriteString(w, `{"data":`+data+`,"error":null}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func soResolve(t *testing.T, srv *httptest.Server, ctx context.Context, sid string) *vaioidc.User {
	t.Helper()
	r := New(Config{BaseURL: srv.URL, Client: srv.Client()})
	u, err := r(ctx, &vaioidc.User{Sub: "s", Email: "a@example.com", SessionID: sid})
	if err != nil {
		t.Fatalf("resolver: %v", err)
	}
	return u
}

func TestSessionOrg_SessionIDIsSentOnlyWhenTheLibraryEnforcesTheContract(t *testing.T) {
	data := `{"user_id":"u",` + soTwoOrgs + `}`
	for name, tc := range map[string]struct {
		ctx  context.Context
		sid  string
		want bool
	}{
		"contract on, sid present":  {vaioidc.ContextWithSessionOrg(context.Background()), soTestSid, true},
		"contract on, no sid":       {vaioidc.ContextWithSessionOrg(context.Background()), "", false},
		"contract off, sid present": {context.Background(), soTestSid, false},
	} {
		t.Run(name, func(t *testing.T) {
			var body map[string]json.RawMessage
			soResolve(t, soServer(t, data, &body), tc.ctx, tc.sid)
			got, present := body["session_id"]
			if present != tc.want {
				t.Fatalf("session_id present=%v, want %v (body %v)", present, tc.want, body)
			}
			if tc.want && string(got) != `"`+soTestSid+`"` {
				t.Fatalf("session_id = %s, want the token's sid", got)
			}
		})
	}
}

func TestSessionOrg_ActiveOrgArms(t *testing.T) {
	on := vaioidc.ContextWithSessionOrg(context.Background())

	t.Run("absent: not covered, today's answer", func(t *testing.T) {
		u := soResolve(t, soServer(t, `{"user_id":"u",`+soTwoOrgs+`}`, nil), on, soTestSid)
		if u.SessionOrg != nil {
			t.Fatalf("SessionOrg = %+v, want nil", u.SessionOrg)
		}
		if u.OrgID != soTestOrgA {
			t.Fatalf("OrgID = %q, want today's default pick", u.OrgID)
		}
	})
	t.Run("object: the choice", func(t *testing.T) {
		data := `{"user_id":"u",` + soTwoOrgs + `,"landing":{"decision":"ready"},"active_org":{"org_id":"org-b","revision":7}}`
		u := soResolve(t, soServer(t, data, nil), on, soTestSid)
		if u.SessionOrg == nil || u.SessionOrg.OrgID != soTestOrgB || u.SessionOrg.Revision != 7 {
			t.Fatalf("SessionOrg = %+v, want org-b rev 7", u.SessionOrg)
		}
	})
	t.Run("null: covered, nothing chosen", func(t *testing.T) {
		data := `{"user_id":"u",` + soTwoOrgs + `,"landing":{"decision":"org_selection","landing_url":"` + soTestChoose + `"},"active_org":null}`
		u := soResolve(t, soServer(t, data, nil), on, soTestSid)
		if u.SessionOrg == nil || u.SessionOrg.OrgID != "" {
			t.Fatalf("SessionOrg = %+v, want covered with nothing chosen", u.SessionOrg)
		}
		if got, ok := u.Landing.RedirectTarget(); !ok || got != soTestChoose {
			t.Fatalf("landing = %q,%v, want the choice page", got, ok)
		}
	})
	t.Run("an answer nobody asked for is ignored", func(t *testing.T) {
		data := `{"user_id":"u",` + soTwoOrgs + `,"active_org":{"org_id":"org-b","revision":7}}`
		u := soResolve(t, soServer(t, data, nil), context.Background(), soTestSid)
		if u.SessionOrg != nil {
			t.Fatalf("SessionOrg = %+v, want nil when no session id was sent", u.SessionOrg)
		}
	})
	t.Run("an object without org_id is an error, never a guess", func(t *testing.T) {
		data := `{"user_id":"u",` + soTwoOrgs + `,"active_org":{"revision":7}}`
		r := New(Config{BaseURL: soServer(t, data, nil).URL, Client: http.DefaultClient})
		if _, err := r(on, &vaioidc.User{Sub: "s", SessionID: soTestSid}); err == nil {
			t.Fatal("want an error")
		}
	})
}

func TestSessionOrg_ChangeURLIsAdmittedLikeALandingURL(t *testing.T) {
	on := vaioidc.ContextWithSessionOrg(context.Background())
	for raw, want := range map[string]string{
		"https://id.example/app/org":   "https://id.example/app/org",
		"javascript:alert(1)":          "",
		"https://user:pw@id.example/x": "",
		"/relative":                    "",
	} {
		data := `{"user_id":"u",` + soTwoOrgs + `,"active_org":{"org_id":"org-a","revision":1,"change_url":"` + raw + `"}}`
		u := soResolve(t, soServer(t, data, nil), on, soTestSid)
		if u.SessionOrg == nil || u.SessionOrg.ChangeURL != want {
			t.Fatalf("%s: SessionOrg = %+v, want change_url %q", raw, u.SessionOrg, want)
		}
	}
}
