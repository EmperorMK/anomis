package playbook

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// runnerFake records the stages a run executed, in order, and answers each
// with either a summary line or the failure the table names.
type runnerFake struct {
	fired []string
	fail  map[string]string
}

func (r *runnerFake) run(_ context.Context, stage Stage) (string, error) {
	r.fired = append(r.fired, stage.Name)
	if msg, ok := r.fail[stage.Name]; ok {
		return "", errors.New(msg)
	}
	return stage.Name + " ran clean", nil
}

// newPlan builds a plan pointed at a temporary directory.
func newPlan(t *testing.T) (*Plan, string) {
	t.Helper()
	dir := t.TempDir()
	return NewPlan("https://example.com", "example.com"), dir
}

// TestRunCarriesTheChain: one pass runs every stage in order and each ends
// done with its summary and log recorded.
func TestRunCarriesTheChain(t *testing.T) {
	plan, dir := newPlan(t)
	fake := &runnerFake{}
	if err := plan.Run(context.Background(), dir, fake.run, Options{}); err != nil {
		t.Fatalf("run: %v", err)
	}
	want := []string{"probe", "enum", "ports", "nuclei", "finding"}
	if len(fake.fired) != len(want) {
		t.Fatalf("ran %v, want %v", fake.fired, want)
	}
	for i, stage := range plan.Stages {
		if fake.fired[i] != want[i] {
			t.Fatalf("order broken: ran %v", fake.fired)
		}
		if stage.Status != StatusDone {
			t.Fatalf("%s ended %s", stage.Name, stage.Status)
		}
		if stage.Summary != stage.Name+" ran clean" {
			t.Fatalf("%s summary %q", stage.Name, stage.Summary)
		}
		if _, err := os.Stat(stage.Output); err != nil {
			t.Fatalf("%s log missing: %v", stage.Name, err)
		}
	}
	if !plan.AllDone() {
		t.Fatal("plan does not read complete")
	}
}

// TestResumeSkipsDoneStages: a second run repeats nothing; only stages
// still pending fire.
func TestResumeSkipsDoneStages(t *testing.T) {
	plan, dir := newPlan(t)
	fake := &runnerFake{fail: map[string]string{"nuclei": "nuclei exploded"}}
	if err := plan.Run(context.Background(), dir, fake.run, Options{}); err != nil {
		t.Fatalf("first run: %v", err)
	}
	// nuclei failed, so finding was skipped for dependency; probe, enum and
	// ports are done. Save the state and load it back as a fresh process
	// would.
	plan.Save(dir)
	loaded, found, err := Load(dir)
	if err != nil || !found {
		t.Fatalf("load: %v found=%v", err, found)
	}
	fake2 := &runnerFake{}
	if err := loaded.Run(context.Background(), dir, fake2.run, Options{}); err != nil {
		t.Fatalf("resume: %v", err)
	}
	// The resume must fire only nuclei and finding, nothing done repeats.
	if len(fake2.fired) != 2 || fake2.fired[0] != "nuclei" || fake2.fired[1] != "finding" {
		t.Fatalf("resume fired %v", fake2.fired)
	}
	for _, stage := range loaded.Stages {
		if stage.Status != StatusDone {
			t.Fatalf("%s ended %s after resume", stage.Name, stage.Status)
		}
	}
}

// TestFailureCascades: a failed dependency leaves its dependents skipped
// with the reason recorded, not run against an unconfirmed target.
func TestFailureCascades(t *testing.T) {
	plan, dir := newPlan(t)
	fake := &runnerFake{fail: map[string]string{"probe": "target unreachable"}}
	if err := plan.Run(context.Background(), dir, fake.run, Options{}); err != nil {
		t.Fatalf("run: %v", err)
	}
	byName := map[string]Stage{}
	for _, stage := range plan.Stages {
		byName[stage.Name] = stage
	}
	if byName["probe"].Status != StatusFailed || byName["probe"].Note != "target unreachable" {
		t.Fatalf("probe %+v", byName["probe"])
	}
	// enum is dependency-free, so it still ran.
	if byName["enum"].Status != StatusDone {
		t.Fatalf("enum should still run: %+v", byName["enum"])
	}
	for _, name := range []string{"ports", "nuclei", "finding"} {
		if byName[name].Status != StatusSkipped {
			t.Fatalf("%s should be skipped, is %s", name, byName[name].Status)
		}
		if want := "dependency failed: probe"; byName[name].Note != want && name != "finding" {
			t.Fatalf("%s note %q", name, byName[name].Note)
		}
	}
}

// TestCrashRecovery: a state file left with a running stage loads it back
// as pending with the interruption noted.
func TestCrashRecovery(t *testing.T) {
	plan, dir := newPlan(t)
	plan.Stages[0].Status = StatusRunning
	plan.Stages[1].Status = StatusDone
	plan.Save(dir)
	loaded, found, err := Load(dir)
	if err != nil || !found {
		t.Fatalf("load: %v found=%v", err, found)
	}
	if loaded.Stages[0].Status != StatusPending || loaded.Stages[0].Note != "interrupted mid-stage" {
		t.Fatalf("running stage not reset: %+v", loaded.Stages[0])
	}
	if loaded.Stages[1].Status != StatusDone {
		t.Fatalf("done stage disturbed: %+v", loaded.Stages[1])
	}
}

// TestFreshRerunsDoneStages: --fresh reopens the finished ones.
func TestFreshRerunsDoneStages(t *testing.T) {
	plan, dir := newPlan(t)
	fake := &runnerFake{}
	if err := plan.Run(context.Background(), dir, fake.run, Options{}); err != nil {
		t.Fatalf("first run: %v", err)
	}
	before := len(fake.fired)
	if err := plan.Run(context.Background(), dir, fake.run, Options{Fresh: true}); err != nil {
		t.Fatalf("fresh run: %v", err)
	}
	if len(fake.fired) != 2*before {
		t.Fatalf("fresh run fired %d more, want %d", len(fake.fired)-before, before)
	}
}

// TestSkipRecordsTheChoice: a skipped stage stays out of the run and says
// why on the record.
func TestSkipRecordsTheChoice(t *testing.T) {
	plan, dir := newPlan(t)
	fake := &runnerFake{}
	if err := plan.Run(context.Background(), dir, fake.run, Options{Skip: []string{"enum"}}); err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, stage := range plan.Stages {
		if stage.Name == "enum" {
			if stage.Status != StatusSkipped || stage.Note != "skipped by the operator" {
				t.Fatalf("enum %+v", stage)
			}
		}
	}
	// finding depends on enum, which was skipped, so finding waits rather
	// than running incomplete.
	for _, stage := range plan.Stages {
		if stage.Name == "finding" && stage.Status == StatusDone {
			t.Fatal("finding ran despite a skipped dependency")
		}
	}
}

// TestOnlyRunsTheNamedStages: an explicitly named stage fires even when its
// dependency has not run yet, and the rest wait.
func TestOnlyRunsTheNamedStages(t *testing.T) {
	plan, dir := newPlan(t)
	fake := &runnerFake{}
	if err := plan.Run(context.Background(), dir, fake.run, Options{Only: []string{"ports"}}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(fake.fired) != 1 || fake.fired[0] != "ports" {
		t.Fatalf("fired %v", fake.fired)
	}
	for _, stage := range plan.Stages {
		if stage.Name == "ports" && stage.Status != StatusDone {
			t.Fatalf("ports %+v", stage)
		}
		if stage.Name != "ports" && stage.Status != StatusPending {
			t.Fatalf("%s should stay pending, is %s", stage.Name, stage.Status)
		}
	}
}

// TestStateFileRoundTrip: what Save writes, Load reads back whole.
func TestStateFileRoundTrip(t *testing.T) {
	plan, dir := newPlan(t)
	fake := &runnerFake{}
	if err := plan.Run(context.Background(), dir, fake.run, Options{}); err != nil {
		t.Fatalf("run: %v", err)
	}
	data, err := os.ReadFile(File(dir))
	if err != nil {
		t.Fatalf("state file: %v", err)
	}
	var back Plan
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatalf("parse: %v", err)
	}
	if back.Target != plan.Target || back.Host != plan.Host || len(back.Stages) != len(plan.Stages) {
		t.Fatalf("round trip mismatch: %+v", back)
	}
}

// TestHostOf: the host comes from the target when there is one, else the
// first inscope token, ports and leading dots stripped, cidrs ignored.
func TestHostOf(t *testing.T) {
	if got := HostOf("https://example.com/path", nil); got != "example.com" {
		t.Fatalf("target host %q", got)
	}
	if got := HostOf("", []string{"10.0.0.5:8443", ".other.com"}); got != "10.0.0.5" {
		t.Fatalf("inscope host %q", got)
	}
	if got := HostOf("", []string{"10.0.0.0/24", "other.com"}); got != "other.com" {
		t.Fatalf("cidr skipped, got %q", got)
	}
	if got := HostOf("", []string{".lab.internal"}); got != "lab.internal" {
		t.Fatalf("dot suffix %q", got)
	}
}

// TestLoadMissingIsNotAnError: no state file yet is the ordinary first run.
func TestLoadMissingIsNotAnError(t *testing.T) {
	_, found, err := Load(t.TempDir())
	if err != nil || found {
		t.Fatalf("missing load: err=%v found=%v", err, found)
	}
}

// TestStageLogLandsUnderTheDir: the logs gather in one place the engagement
// object carries.
func TestStageLogLandsUnderTheDir(t *testing.T) {
	plan, dir := newPlan(t)
	fake := &runnerFake{}
	if err := plan.Run(context.Background(), dir, fake.run, Options{}); err != nil {
		t.Fatalf("run: %v", err)
	}
	for _, stage := range plan.Stages {
		if want := filepath.Join(dir, "playbook", stage.Name+".log"); stage.Output != want {
			t.Fatalf("%s output %q, want %q", stage.Name, stage.Output, want)
		}
	}
}
