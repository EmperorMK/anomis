package anerr

import (
	"errors"
	"fmt"
	"testing"
)

// TestKindSurvivesWrapping: a refusal wrapped in prose keeps its kind,
// because every call site wraps with %w.
func TestKindSurvivesWrapping(t *testing.T) {
	sentinel := New(KindScopeRefusal, "out of scope")
	err := fmt.Errorf("%w: example.com does not match any in-scope token", sentinel)
	if got := KindOf(err); got != KindScopeRefusal {
		t.Fatalf("the wrap lost the kind: %q", got)
	}
	if !errors.Is(err, sentinel) {
		t.Fatal("errors.Is broke on the wrap")
	}
	if !IsRefusal(err) {
		t.Fatal("a scope refusal is not a refusal?")
	}
	if ExitCode(err) != 2 {
		t.Fatalf("a refusal exits %d, want 2", ExitCode(err))
	}
}

// TestPlainErrorsRideInternal: an error nobody typed still answers, as
// internal, and exits 1.
func TestPlainErrorsRideInternal(t *testing.T) {
	err := errors.New("connection reset")
	if got := KindOf(err); got != KindInternal {
		t.Fatalf("plain error gave %q", got)
	}
	if IsRefusal(err) {
		t.Fatal("a plain failure is not a refusal")
	}
	if ExitCode(err) != 1 {
		t.Fatalf("a failure exits %d, want 1", ExitCode(err))
	}
	if KindOf(nil) != "" {
		t.Fatal("nil has a kind?")
	}
}

// TestSameKindCountsAsSentinel: two values of one kind answer errors.Is
// on each other, so a caller can test against any instance of the kind.
func TestSameKindCountsAsSentinel(t *testing.T) {
	local := New(KindRateLimited, "rate limited: 2/2 sent this window")
	remote := New(KindRateLimited, "rate limited")
	if !errors.Is(local, remote) {
		t.Fatal("the same kind should answer errors.Is")
	}
	other := New(KindBudgetExhausted, "budget exhausted")
	if errors.Is(local, other) {
		t.Fatal("a different kind should not answer errors.Is")
	}
}
