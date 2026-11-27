package anerr

// anerr is the typed error face: the same story a client could read as
// text, carrying a kind it can branch on. A refusal (the scope gate said
// no) and a failure (the network or the store did) are different shapes of
// answer, and an MCP client should not have to parse prose to tell them
// apart. The sentinels live as typed values, so every fmt.Errorf that
// wraps them with %w keeps the kind, and errors.Is keeps working.

import (
	"errors"
	"fmt"
)

// Kinds are a closed set: a client can switch on them.
const (
	KindScopeRefusal    = "scope_refusal"    // the engagement's rules said no
	KindBadInput        = "bad_input"        // the request itself is malformed
	KindNoEngagement    = "no_engagement"    // a call that needs an open engagement
	KindRateLimited     = "rate_limited"     // the engagement's rpm budget refused
	KindBudgetExhausted = "budget_exhausted" // the engagement's total cap refused
	KindUnavailable     = "unavailable"      // a dependency (network, binary, source) is not there
	KindInternal        = "internal"         // ours, not the caller's
)

// Error is the typed face of a refusal or failure.
type Error struct {
	Kind string
	Msg  string
}

// New makes one typed error value, meant to be shared as a sentinel.
func New(kind, msg string) *Error {
	return &Error{Kind: kind, Msg: msg}
}

func (e *Error) Error() string { return e.Msg }

// Is keeps the sentinel pattern working: any error of the same kind counts
// as this one, so errors.Is(err, ErrOutOfScope) still answers on a wrap.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Kind == e.Kind
}

// KindOf reads the kind off an error, following every wrap, or answers
// KindInternal when the error is plain.
func KindOf(err error) string {
	if err == nil {
		return ""
	}
	var typed *Error
	if errors.As(err, &typed) {
		return typed.Kind
	}
	return KindInternal
}

// IsRefusal: a refusal is the engagement's rules or the caller's own
// request saying no, never a broken dependency. A client retries a
// failure and amends a refusal.
func IsRefusal(err error) bool {
	switch KindOf(err) {
	case KindScopeRefusal, KindBadInput, KindNoEngagement, KindRateLimited, KindBudgetExhausted:
		return true
	}
	return false
}

// ExitCode maps a kind to the CLI's exit code: refusals exit 2 (the
// operator's move), everything else exits 1.
func ExitCode(err error) int {
	if err == nil {
		return 0
	}
	if IsRefusal(err) {
		return 2
	}
	return 1
}

var _ = fmt.Sprintf // keep fmt for future formatted helpers
