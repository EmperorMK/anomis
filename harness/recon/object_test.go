package recon

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// objectHome isolates the data and workspace roots for one test and cleans
// up after.
func objectHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("ANOMIS_HOME", filepath.Join(home, "data"))
	t.Setenv("ANOMIS_WORKSPACE", filepath.Join(home, "workspace"))
	return home
}

// TestCreateMakesOneObject covers the whole object lifecycle: create lays
// the directory and the record, the routing accessors point the tools
// inside it, stop keeps the object, resume reopens it in place.
func TestCreateMakesOneObject(t *testing.T) {
	objectHome(t)
	created, err := Create(Engagement{
		Target:    "https://example.com",
		Objective: "test the object",
		RPM:       10,
		Rules:     []string{"no destructive requests", "business hours only"},
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Dir == "" || !strings.HasPrefix(created.Dir, filepath.Join(filepath.Dir(created.Dir))) {
		t.Fatalf("created dir %q is not under a parent", created.Dir)
	}
	if filepath.Dir(created.Dir) != EngagementsRoot() {
		t.Fatalf("created dir %q is not under the engagements root %q", created.Dir, EngagementsRoot())
	}
	if !created.Active {
		t.Fatal("created engagement is not active")
	}
	// The record inside the object carries the whole engagement.
	data, err := os.ReadFile(objectFile(created.Dir))
	if err != nil {
		t.Fatalf("object record: %v", err)
	}
	var stored Engagement
	if err := json.Unmarshal(data, &stored); err != nil {
		t.Fatalf("record parse: %v", err)
	}
	if stored.Dir != created.Dir || stored.Target != created.Target || len(stored.Rules) != 2 {
		t.Fatalf("record mismatch: %+v", stored)
	}
	// The object's own subdirectories resolve under it.
	if got := ReceiptsDir(); got != filepath.Join(created.Dir, "receipts") {
		t.Fatalf("receipts dir %q is not inside the object", got)
	}
	if got := CoverageDir(); got != filepath.Join(created.Dir, "coverage") {
		t.Fatalf("coverage dir %q is not inside the object", got)
	}
	if got := FindingsDir(); got != filepath.Join(created.Dir, "findings") {
		t.Fatalf("findings dir %q is not inside the object", got)
	}
	// Stop keeps the object; resume reopens it with the same record.
	Stop()
	if _, ok := Active(); ok {
		t.Fatal("stop left an active engagement")
	}
	if _, err := os.Stat(objectFile(created.Dir)); err != nil {
		t.Fatalf("object did not survive stop: %v", err)
	}
	resumed, err := Resume(created.Dir)
	if err != nil {
		t.Fatalf("resume: %v", err)
	}
	if resumed.Dir != created.Dir || resumed.Target != created.Target || !resumed.Active {
		t.Fatalf("resume mismatch: %+v", resumed)
	}
	current, ok := Active()
	if !ok || current.Dir != created.Dir {
		t.Fatalf("resume did not reactivate the engagement: %+v ok=%v", current, ok)
	}
	Stop()
}

// TestCreateSlugCollision: two engagements against one host inside the same
// minute land in distinct directories.
func TestCreateSlugCollision(t *testing.T) {
	objectHome(t)
	first, err := Create(Engagement{Target: "https://Example.com"})
	if err != nil {
		t.Fatalf("first create: %v", err)
	}
	second, err := Create(Engagement{Target: "https://example.com"})
	if err != nil {
		t.Fatalf("second create: %v", err)
	}
	if first.Dir == second.Dir {
		t.Fatalf("both engagements landed in %q", first.Dir)
	}
	base := filepath.Base(first.Dir)
	if !strings.HasPrefix(base, "example-com-") {
		t.Fatalf("slug %q does not carry the flattened host", base)
	}
	Stop()
	Stop()
}

// TestRoutingFallsBackToGlobalDirs: a bare engagement (engage open, no
// object) keeps the tools in their global locations.
func TestRoutingFallsBackToGlobalDirs(t *testing.T) {
	objectHome(t)
	// receiptsBase is computed at package init, before the test sets the
	// environment, so it is aimed by hand here like the probe tests do.
	receiptsBase = os.Getenv("ANOMIS_HOME")
	if err := SetActive(Engagement{Target: "https://example.com"}); err != nil {
		t.Fatalf("open: %v", err)
	}
	want := filepath.Join(receiptsBase, "recon", "receipts")
	if got := ReceiptsDir(); got != want {
		t.Fatalf("bare engagement receipts %q, want %q", got, want)
	}
	want = filepath.Join(os.Getenv("ANOMIS_HOME"), "findings")
	if got := FindingsDir(); got != want {
		t.Fatalf("bare engagement findings %q, want %q", got, want)
	}
	Stop()
}

// TestListMarksTheOpenOne: list reads the records on disk and marks the
// engagement that is open right now.
func TestListMarksTheOpenOne(t *testing.T) {
	objectHome(t)
	kept, err := Create(Engagement{Target: "https://a.example"})
	if err != nil {
		t.Fatalf("create a: %v", err)
	}
	Stop()
	if _, err := Create(Engagement{Target: "https://b.example"}); err != nil {
		t.Fatalf("create b: %v", err)
	}
	list, err := List()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("list holds %d objects, want 2", len(list))
	}
	for _, e := range list {
		if e.Dir == kept.Dir && e.Active {
			t.Fatal("a closed engagement object is marked open")
		}
		if e.Dir != kept.Dir && !e.Active {
			t.Fatal("the open engagement object is not marked")
		}
	}
	Stop()
}
