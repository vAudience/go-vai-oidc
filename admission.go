package vaioidc

// Admission — the login gates and the UserResolver as ONE function (v0.25.0).
//
// Until v0.25.0 this sequence lived inline in handleLoginCallback, which was
// fine while the callback was its only caller. Revalidation's re-resolution
// (Config.ReresolveOnRevalidate) asks the same question — "may this identity
// hold a session, and with which org and memberships?" — so it calls the same
// function instead of carrying a second copy that would drift the first time a
// gate is added to one and not the other.
//
// ⚠️ admitIdentity DOES NOT LOG. Each caller logs its own refusal, because the
// same verdict means different things at the two call sites (a login that is
// refused vs. a live session that is ended), and the callback's log lines are
// kept byte-identical to v0.24.0 so no consumer's log-based alerting moves.

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
)

var (
	// errResolverFailed marks a UserResolver that returned an ERROR. The
	// callback refuses the login on it; revalidation fails OPEN on it, because
	// an error is the identity backend failing to answer, not answering "no".
	errResolverFailed = errors.New("vai-oidc: UserResolver returned an error")

	// errResolverNoUser marks a UserResolver that returned (nil, nil): the
	// resolver's explicit "no session for this person" (obolresolver answers
	// it for a person with no membership and no redirecting landing). Both the
	// callback and revalidation treat it as a refusal.
	errResolverNoUser = errors.New("vai-oidc: UserResolver returned no user")

	// errResolverFailsGate marks a UserResolver whose answer no longer passes
	// the configured identity gates (v0.43.0): typically a resolver that builds
	// a new User and drops EmailVerified, or rewrites Email. The session is
	// re-checked against the gates whenever it is read, so such an answer
	// would mint a session that is refused on its first use; the login is
	// refused here instead, with a reason that names the resolver.
	errResolverFailsGate = errors.New("vai-oidc: UserResolver answer fails the configured identity gate")
)

// identityGates applies the configured pure identity gates to a user:
// RequireEmailVerified, then RequireEmailDomain. It reads only the user, so it
// runs at login, on the resolver's answer, at IssueSession and whenever a
// session cookie is read. nil means the gates pass (or none is configured).
func (a *Auth) identityGates(user *User) error {
	if a.cfg.RequireEmailVerified && (user == nil || !user.EmailVerified) {
		return ErrEmailNotVerified
	}
	return enforceEmailDomain(user, a.cfg.RequireEmailDomain)
}

// admitIdentity runs the login gates, in the callback's order, and then the
// UserResolver, over an identity extracted from a verified ID token (or, at
// revalidation, recovered from the session).
//
// It returns the user the session should hold, or one of:
//
//   - ErrEmailNotVerified — Config.RequireEmailVerified (implied by
//     RequireEmailDomain since v0.43.0) and the identity is not verified. Runs first: an unverified address makes the domain gate's
//     verdict meaningless, and the rejection must not depend on which domain
//     the (unproven) address claims.
//   - ErrEmailClaimMissing / ErrEmailDomainMismatch — Config.RequireEmailDomain.
//     Runs BEFORE UserResolver so a custom resolver does not need to know about
//     the rule and so the rejection never carries resolver-side state.
//   - errResolverFailed (wrapping the resolver's error) — the resolver erred.
//   - errResolverNoUser — the resolver returned (nil, nil).
//
// With no UserResolver configured the identity is returned as-is.
func (a *Auth) admitIdentity(ctx context.Context, kind Admission, user *User) (*User, error) {
	ctx = ContextWithAdmission(ctx, kind)
	if a.cfg.SessionOrg.Enabled {
		ctx = ContextWithSessionOrg(ctx)
	}
	if gateErr := a.identityGates(user); gateErr != nil {
		return nil, gateErr
	}
	if a.cfg.UserResolver == nil {
		return user, nil
	}
	resolved, resolveErr := a.cfg.UserResolver(ctx, user)
	if resolveErr != nil {
		return nil, errors.Join(errResolverFailed, resolveErr)
	}
	if resolved == nil {
		return nil, errResolverNoUser
	}
	if gateErr := a.identityGates(resolved); gateErr != nil {
		return nil, errors.Join(errResolverFailsGate, gateErr)
	}
	// v0.44.0: an answer under the one-organisation contract decides OrgID, and
	// one the contract does not admit is a refusal, never a fallback. Applied
	// whatever Config says: an answer that carries it is safe only if obeyed.
	if soErr := admitSessionOrg(resolved); soErr != nil {
		return nil, errors.Join(errResolverNoUser, soErr)
	}
	return resolved, nil
}

// Admission names why the UserResolver is being asked (v0.26.0). A resolver
// with side effects that belong to a SIGN-IN — an audit row, a "last login"
// stamp, invite acceptance — reads it with AdmissionFromContext and performs
// them on AdmissionLogin only. Without it, ReresolveOnRevalidate turned every
// revalidation interval into a second, fabricated sign-in.
type Admission string

const (
	// AdmissionLogin: the login callback, after a fresh authorization-code
	// exchange. A person signed in.
	AdmissionLogin Admission = "login"
	// AdmissionRevalidation: Config.ReresolveOnRevalidate re-asking the
	// resolver for a LIVE session after a successful refresh grant. Nobody
	// signed in; the question is only whether the org/role answer changed.
	AdmissionRevalidation Admission = "revalidation"
)

type admissionKey struct{}

// ContextWithAdmission returns ctx carrying kind, exactly as the library hands
// it to the UserResolver (v0.27.0). It exists so a consumer can TEST its
// resolver's revalidation arm without a fake identity provider: the key is
// unexported, so without it only the library could build that context and the
// arm a sign-in side effect must skip would be reachable by no consumer test.
// A consumer's own code gains nothing by calling it in production.
func ContextWithAdmission(ctx context.Context, kind Admission) context.Context {
	return context.WithValue(ctx, admissionKey{}, kind)
}

// AdmissionFromContext reports why the UserResolver was called. It answers ""
// for a context the library did not build — a resolver invoked directly by a
// consumer's own code or test — which a resolver must treat as neither kind
// rather than guess.
func AdmissionFromContext(ctx context.Context) Admission {
	if ctx == nil {
		return ""
	}
	kind, _ := ctx.Value(admissionKey{}).(Admission)
	return kind
}

// admissionReason names a refusal from admitIdentity for a log line.
func admissionReason(err error) string {
	switch {
	case errors.Is(err, errSessionOrgNotMember):
		return logReasonSessionOrgNotMember
	case errors.Is(err, errSessionOrgUnchosen):
		return logReasonSessionOrgUnchosen
	case errors.Is(err, errResolverFailsGate):
		return logReasonResolverFailsGate
	case errors.Is(err, ErrEmailNotVerified):
		return logReasonEmailUnverified
	case errors.Is(err, ErrEmailDomainMismatch), errors.Is(err, ErrEmailClaimMissing):
		return domainReason(err)
	case errors.Is(err, errResolverNoUser):
		return logReasonResolverNoUser
	case errors.Is(err, errResolverFailed):
		return logReasonResolverFailed
	default:
		return err.Error()
	}
}

// logLoginRefusal writes the callback's refusal log line for err, exactly as
// handleLoginCallback wrote it inline before v0.25.0.
func (a *Auth) logLoginRefusal(r *http.Request, user *User, err error) {
	// extractUser cannot return nil today, but the gates are documented
	// nil-tolerant and sit before any UserResolver call — guard the log sites
	// so a future extractor change cannot crash the rejection log path.
	var sub, emailDomain string
	if user != nil {
		sub = user.Sub
		emailDomain = emailDomainOf(user.Email)
	}
	switch {
	case errors.Is(err, errResolverFailsGate):
		// Checked first: the joined error also matches the gate it failed, and
		// the person's token passed that gate; the resolver's answer did not.
		a.logger.Warn(logMsgResolverFailsGate,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyReason, logReasonResolverFailsGate),
			slog.String(logKeyGate, admissionReason(resolverError(err))),
			slog.String(logKeySub, sub),
			slog.String(logKeyClientIP, clientIP(r)),
		)
	case errors.Is(err, ErrEmailNotVerified):
		a.logger.Warn(logMsgEmailUnverifiedRejected,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyReason, logReasonEmailUnverified),
			slog.String(logKeySub, sub),
			slog.String(logKeyClientIP, clientIP(r)),
		)
	case errors.Is(err, ErrEmailDomainMismatch), errors.Is(err, ErrEmailClaimMissing):
		a.logger.Warn(logMsgEmailDomainRejected,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyReason, domainReason(err)),
			slog.String(logKeySub, sub),
			slog.String(logKeyEmailDomain, emailDomain),
			slog.String(logKeyRequiredDomain, a.cfg.RequireEmailDomain),
			slog.String(logKeyClientIP, clientIP(r)),
		)
	case errors.Is(err, errResolverNoUser):
		a.logger.Warn(logMsgResolverNoUser,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeySub, sub),
			slog.String(logKeyClientIP, clientIP(r)),
		)
	default:
		// errResolverFailed: the message is the resolver's own error, as before.
		a.logger.Warn(logMsgResolverRejected,
			slog.String(logKeyComponent, logComponent),
			slog.String(logKeyError, resolverError(err).Error()),
			slog.String(logKeySub, sub),
			slog.String(logKeyClientIP, clientIP(r)),
		)
	}
}

// resolverError unwraps the resolver's own error from errResolverFailed, so a
// log line carries what the resolver said and not the library's marker.
func resolverError(err error) error {
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range joined.Unwrap() {
			if !errors.Is(e, errResolverFailed) && !errors.Is(e, errResolverFailsGate) {
				return e
			}
		}
	}
	return err
}
