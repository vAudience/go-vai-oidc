package vaioidc

import (
	"errors"
	"strings"
)

// enforceEmailDomain checks the user's email claim against the
// configured required domain. Empty requiredDomain disables the
// check (returns nil). The caller is expected to have lowercased
// requiredDomain via applyDefaults().
//
// Since v0.43.0 the claim is read by the same strict parse as
// StaffPolicy (strictEmailDomain): a bare RFC 5322 addr-spec, no
// display name, no surrounding whitespace, parsed back to exactly the
// claim, then an exact (case-insensitive) domain comparison. So a
// second `@`, a display-name form, a quoted local part, a comment and a
// trailing dot are refused as malformed, and a look-alike or a
// sub-domain is a mismatch.
//
// This is a DOMAIN match only; email_verified is enforced by the
// RequireEmailVerified check that admitIdentity runs before it, and which
// RequireEmailDomain implies since v0.43.0 unless AllowUnverifiedEmailDomain
// opts out (see SECURITY.md).
//
// Returns ErrEmailClaimMissing when the gate is active and the email
// claim is empty or does not parse strictly. Returns
// ErrEmailDomainMismatch when the parsed domain does not equal
// requiredDomain.
func enforceEmailDomain(user *User, requiredDomain string) error {
	if requiredDomain == "" {
		return nil
	}
	if user == nil {
		return ErrEmailClaimMissing
	}
	domain, ok := strictEmailDomain(user.Email)
	if !ok {
		return ErrEmailClaimMissing
	}
	if !strings.EqualFold(domain, requiredDomain) {
		return ErrEmailDomainMismatch
	}
	return nil
}

// emailDomainOf returns the lowercased part after the last `@` of an
// email address, or "" if no `@` separator is present, OR if the `@`
// is the last rune (`"foo@"` — empty domain). It does not validate:
// the gates call it only on an address strictEmailDomain has already
// parsed, and the rejection log uses it for its domain field.
func emailDomainOf(email string) string {
	if email == "" {
		return ""
	}
	idx := strings.LastIndex(email, emailAtSeparator)
	if idx < 0 || idx == len(email)-1 {
		return ""
	}
	return strings.ToLower(email[idx+1:])
}

// domainReason maps a gate error to a stable reason-string for
// structured logs. Unknown errors fall through to the error's text.
func domainReason(err error) string {
	switch {
	case errors.Is(err, ErrEmailDomainMismatch):
		return logReasonEmailDomainMismatch
	case errors.Is(err, ErrEmailClaimMissing):
		return logReasonEmailDomainMissingClaim
	default:
		return err.Error()
	}
}
