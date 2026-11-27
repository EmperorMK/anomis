package playbook

// playbook.go is the engagement playbook: the standard reconnaissance chain,
// probe, enum, ports, nuclei, finding, run as one resumable plan instead of
// five separate commands.
//
// The plan lives in a state file inside the engagement object (or the data
// directory for a bare engagement). Every stage transition is written back
// before the next stage starts, so a run killed midway leaves a checkpoint
// a resumed run picks up from: done stages do not repeat, a stage the crash
// caught mid-flight goes back to pending, and the chain continues where it
// stopped. Dependencies gate the chain: a stage whose dependency failed is
// skipped with the reason recorded, not silently run against a target the
// earlier stage never confirmed.

import (
	"anomis/internal/anerr"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"anomis/internal/logger"
)

// Stage statuses. Pending means not yet run in this plan; running is a
// transient state Load resets, because a checkpoint never survives a crash
// with a stage still marked running; done and failed record the outcome;
// skipped records a stage the plan chose not to run, always with a note.
const (
	StatusPending = "pending"
	StatusRunning = "running"
	StatusDone    = "done"
	StatusFailed  = "failed"
	StatusSkipped = "skipped"
)

// Stage is one step of the chain.
type Stage struct {
	// Name is the stage's own name; Tool is the anomis tool that runs it.
	// They differ only where a stage drives a tool with a fixed mode.
	Name      string   `json:"name"`
	Tool      string   `json:"tool"`
	DependsOn []string `json:"depends_on,omitempty"`
	Status    string   `json:"status"`
	// Args are the arguments the stage passes the tool, resolved from the
	// engagement when the plan was created. An operator can override them
	// per run through the runner.
	Args map[string]any `json:"args,omitempty"`
	// Summary is the first line of the stage's output, what a status read
	// shows without opening the logs.
	Summary string `json:"summary,omitempty"`
	// Output is the path the stage's full output was written to.
	Output string `json:"output,omitempty"`
	// Note records why a stage was skipped, or the error line of a failure.
	Note       string `json:"note,omitempty"`
	StartedAt  int64  `json:"started_at,omitempty"`
	FinishedAt int64  `json:"finished_at,omitempty"`
	Attempts   int    `json:"attempts,omitempty"`
}

// Plan is the playbook state: the chain and where each stage stands.
type Plan struct {
	Target    string  `json:"target"`
	Host      string  `json:"host"`
	Stages    []Stage `json:"stages"`
	UpdatedAt int64   `json:"updated_at"`
}

// Options bound one run of the plan.
type Options struct {
	// Only names stages to run explicitly. A named stage runs even when a
	// dependency is not done; an unnamed one waits.
	Only []string
	// Skip names stages this run must not touch, recorded as skipped.
	Skip []string
	// Fresh reopens done stages for a full re-run.
	Fresh bool
	// Timeout caps one stage. Zero means the runner's own judgment.
	Timeout time.Duration
}

// StageRunner drives one stage: it translates the stage's arguments for its
// tool, runs the tool under the context and returns the summary line. The
// cmd wiring hands in the real tools; tests hand in fakes.
type StageRunner func(ctx context.Context, stage Stage) (string, error)

// NewPlan builds the canonical chain for an engagement target. The stages
// carry the arguments a first pass needs; a run may override them.
func NewPlan(target, host string) *Plan {
	target = strings.TrimRight(strings.TrimSpace(target), "/")
	return &Plan{
		Target: target,
		Host:   host,
		Stages: []Stage{
			{
				Name:   "probe",
				Tool:   "probe",
				Status: StatusPending,
				Args:   map[string]any{"url": target + "/", "mode": "single"},
			},
			{
				Name:   "enum",
				Tool:   "enum",
				Status: StatusPending,
				Args:   map[string]any{"mode": "subdomains", "domain": host},
			},
			{
				Name:      "ports",
				Tool:      "ports",
				DependsOn: []string{"probe"},
				Status:    StatusPending,
				Args:      map[string]any{"host": host, "top": float64(100)},
			},
			{
				Name:      "nuclei",
				Tool:      "nuclei",
				DependsOn: []string{"probe"},
				Status:    StatusPending,
				Args:      map[string]any{"target": target},
			},
			{
				Name:      "finding",
				Tool:      "finding",
				DependsOn: []string{"probe", "enum", "ports", "nuclei"},
				Status:    StatusPending,
				Args:      map[string]any{"mode": "list"},
			},
		},
	}
}

// HostOf pulls the host an engagement targets: the target url's host when
// one is set, else the first inscope token's host part.
func HostOf(target string, inscope []string) string {
	if parsed, err := url.Parse(strings.TrimSpace(target)); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	for _, token := range inscope {
		token = strings.TrimPrefix(strings.TrimSpace(token), ".")
		if token == "" {
			continue
		}
		if host, _, err := net.SplitHostPort(token); err == nil {
			return host
		}
		if strings.Contains(token, "/") {
			continue // a cidr is a range, not one host
		}
		return token
	}
	return ""
}

// File is the state file's path under the engagement directory, or the data
// directory when the engagement carries no object.
func File(dir string) string {
	return filepath.Join(dir, "playbook.json")
}

// Load reads the plan from dir, resetting any stage a crash caught
// mid-flight back to pending: a checkpoint never records a result that did
// not finish.
func Load(dir string) (*Plan, bool, error) {
	data, err := os.ReadFile(File(dir))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	var plan Plan
	if err := json.Unmarshal(data, &plan); err != nil {
		return nil, false, fmt.Errorf("the playbook state at %s is broken: %w", File(dir), err)
	}
	for i := range plan.Stages {
		if plan.Stages[i].Status == StatusRunning {
			plan.Stages[i].Status = StatusPending
			plan.Stages[i].Note = "interrupted mid-stage"
		}
	}
	return &plan, true, nil
}

// Save writes the plan as a checkpoint. Failure is a log, never a run
// failure: the stage that just finished is real even if the checkpoint
// could not land, and the next Save catches it up.
func (p *Plan) Save(dir string) {
	p.UpdatedAt = time.Now().Unix()
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		logger.Warn("playbook: state not written: " + err.Error())
		return
	}
	if err := writeAtomic(File(dir), data); err != nil {
		logger.Warn("playbook: state not written: " + err.Error())
	}
}

// Run carries the chain as far as this call can take it and returns nil
// when every stage it touched ended done or skipped. A failed stage stops
// the chain (its dependents are skipped) but is not itself an error: the
// state on disk is the report.
func (p *Plan) Run(ctx context.Context, dir string, run StageRunner, opts Options) error {
	for i := range p.Stages {
		stage := &p.Stages[i]
		if len(opts.Only) > 0 && !contains(opts.Only, stage.Name) {
			continue
		}
		if contains(opts.Skip, stage.Name) {
			if stage.Status == StatusDone && !opts.Fresh {
				continue
			}
			stage.Status = StatusSkipped
			stage.Note = "skipped by the operator"
			p.Save(dir)
			continue
		}
		if stage.Status == StatusDone && !opts.Fresh {
			continue
		}
		missing, failed := depsState(p, stage)
		if failed != "" {
			stage.Status = StatusSkipped
			stage.Note = "dependency failed: " + failed
			p.Save(dir)
			continue
		}
		if missing != "" && !contains(opts.Only, stage.Name) {
			// Not explicitly asked for and its dependency has not run
			// yet; the next pass of the chain picks it up.
			stage.Note = "waiting on " + missing
			p.Save(dir)
			continue
		}
		if err := p.runStage(ctx, dir, stage, run, opts); err != nil {
			return err
		}
	}
	return nil
}

// runStage executes one stage and records the outcome, checkpointing before
// the stage starts, after it ends, and never in between.
func (p *Plan) runStage(ctx context.Context, dir string, stage *Stage, run StageRunner, opts Options) error {
	stage.Status = StatusRunning
	stage.Note = ""
	stage.StartedAt = time.Now().Unix()
	stage.Attempts++
	p.Save(dir)

	stageCtx := ctx
	if opts.Timeout > 0 {
		timeoutCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
		defer cancel()
		stageCtx = timeoutCtx
	}
	summary, err := run(stageCtx, *stage)

	stage.FinishedAt = time.Now().Unix()
	if err != nil {
		if ctxErr := stageCtx.Err(); ctxErr != nil {
			stage.Status = StatusFailed
			stage.Note = "timed out or cancelled"
			p.Save(dir)
			return nil
		}
		stage.Status = StatusFailed
		stage.Note = firstLine(err.Error())
		p.Save(dir)
		return nil
	}
	if err := writeStageLog(dir, stage.Name, summary); err != nil {
		logger.Warn("playbook: stage log not written: " + err.Error())
	}
	stage.Status = StatusDone
	stage.Summary = firstLine(summary)
	stage.Output = stageLogPath(dir, stage.Name)
	p.Save(dir)
	return nil
}

// depsState reports the first dependency still pending and the first one
// that failed.
func depsState(p *Plan, stage *Stage) (missing, failed string) {
	for _, dep := range stage.DependsOn {
		for i := range p.Stages {
			if p.Stages[i].Name != dep {
				continue
			}
			switch p.Stages[i].Status {
			case StatusDone:
				// satisfied
			case StatusFailed:
				return "", dep
			default:
				if missing == "" {
					missing = dep
				}
			}
		}
	}
	return missing, failed
}

// AllDone reports whether every stage ended done or skipped, the state a
// finished engagement's playbook shows.
func (p *Plan) AllDone() bool {
	for _, stage := range p.Stages {
		if stage.Status != StatusDone && stage.Status != StatusSkipped {
			return false
		}
	}
	return true
}

// stageLogPath is where a stage's full output is kept.
func stageLogPath(dir, name string) string {
	return filepath.Join(dir, "playbook", name+".log")
}

func writeStageLog(dir, name, output string) error {
	path := stageLogPath(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return writeAtomic(path, []byte(output))
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func contains(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ErrNoEngagement is what a playbook run without an open engagement says.
// It is typed (internal/anerr): KindNoEngagement, so a client branches on
// the kind instead of the words.
var ErrNoEngagement = anerr.New(anerr.KindNoEngagement, "no active engagement: open one with anomis init or engage open")
