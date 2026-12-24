// Package vaioidc provides drop-in OIDC browser login with org resolution for vAI Go services.
//
// It handles the complete Keycloak OIDC Authorization Code Flow with PKCE,
// AES-256-GCM encrypted session cookies, org resolution via UserResolver callback,
// and chi-compatible middleware.
//
// Usage:
//
//	auth, err := vaioidc.New(ctx, vaioidc.Config{
//	    KeycloakURL:   cfg.OIDC.BaseURL,
//	    Realm:         cfg.OIDC.Realm,
//	    ClientID:      cfg.OIDC.ClientID,
//	    ClientSecret:  cfg.OIDC.ClientSecret,
//	    CallbackURL:   cfg.OIDC.CallbackURL,
//	    SessionSecret: cfg.OIDC.SessionSecret, // base64-encoded 32 bytes
//	    UserResolver:  myUserResolver,          // resolves user.OrgID via your backend
//	})
//	if err != nil {
//	    log.Fatal(err)
//	}
//
//	r := chi.NewRouter()
//	r.Mount("/auth", auth.Routes())
//	r.With(auth.RequireSession()).Get("/dashboard", handleDashboard)
//
// Protected handlers access the authenticated user via context:
//
//	user := vaioidc.UserFromContext(r.Context())
//	fmt.Println(user.Email, user.OrgID)
//
// Email-domain gate (v0.7.0+): set Config.RequireEmailDomain to a
// bare domain (e.g. "example.com") to reject logins whose id_token
// email-claim domain does not match. Since v0.43.0 the claim must
// parse strictly as one bare addr-spec (no second `@`, display name,
// quoted local part, comment or trailing dot), and the domain must
// match exactly (case-insensitive); the gate runs before UserResolver. Empty value (the default)
// disables the check.
//
// Since v0.43.0 the domain gate also requires email_verified: setting
// RequireEmailDomain implies Config.RequireEmailVerified, because a domain
// match on an unverified address is not a trust boundary on a multi-tenant
// IdP. Config.AllowUnverifiedEmailDomain is the named opt-out back to a
// domain-only match (New() warns on every boot). See SECURITY.md.
//
// Staff surfaces (v0.24.0): Auth.RequireStaff(VAIStaffPolicy()) is the one
// staff predicate — a session, email_verified, an exact @vaudience.ai domain
// and the obol-system-admin or vai-business-manager realm role.
package vaioidc
