package main

// playbook.go wires the engagement playbook to the real tools: the plan is
// state, this is the driving. One stage, one tool call, translated from the
// stage's own arguments, the gate inside each tool still enforced.

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"anomis/harness/operation"
	"anomis/harness/playbook"
	"anomis/harness/recon"
	"anomis/internal/paths"
)

// stateDir is where the playbook state lives: the engagement object when the
// engagement carries one, the data directory otherwise.
func stateDir() string {
	if e, ok := recon.Active(); ok && e.Dir != "" {
		return e.Dir
	}
	return paths.DataDir()
}

// playbookCmd runs or inspects the chain.
func playbookCmd(argv []string) {
	fs := flag.NewFlagSet("playbook", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var only, skip multiFlag
	fs.Var(&only, "stage", "run only this stage (repeatable)")
	fs.Var(&skip, "skip", "skip this stage (repeatable)")
	fresh := fs.Bool("fresh", false, "re-run stages that are already done")
	status := fs.Bool("status", false, "print the plan and leave")
	timeout := fs.Int64("timeout", 1800, "per-stage timeout in seconds")
	if err := fs.Parse(argv); err != nil {
		os.Exit(2)
	}

	e, ok := recon.Active()
	if !ok {
		fmt.Fprintln(os.Stderr, "anomis playbook: "+playbook.ErrNoEngagement.Error())
		os.Exit(2)
	}
	host := playbook.HostOf(e.Target, e.InScope)

	plan, found, err := playbook.Load(stateDir())
	if err != nil {
		fmt.Fprintf(os.Stderr, "anomis playbook: %v\n", err)
		os.Exit(2)
	}
	if found && plan.Target != "" && plan.Target != strings.TrimRight(e.Target, "/") && !*status && len(only) == 0 {
		fmt.Fprintf(os.Stderr, "anomis playbook: the saved plan targets %s but the open engagement targets %s; use --fresh to start over\n", plan.Target, e.Target)
		os.Exit(2)
	}
	if !found {
		plan = playbook.NewPlan(e.Target, host)
	}

	if *status {
		printPlan(plan)
		return
	}

	opts := playbook.Options{
		Only:    []string(only),
		Skip:    []string(skip),
		Fresh:   *fresh,
		Timeout: time.Duration(*timeout) * time.Second,
	}
	if err := plan.Run(context.Background(), stateDir(), driveTool, opts); err != nil {
		fmt.Fprintf(os.Stderr, "anomis playbook: %v\n", err)
		os.Exit(2)
	}
	printPlan(plan)
	if plan.AllDone() {
		fmt.Println("playbook complete; the stage logs and the receipt trail are under the engagement")
	} else {
		fmt.Println("playbook paused; run it again to resume from the checkpoint")
	}
}

// printPlan renders the chain the way a status read should read.
func printPlan(plan *playbook.Plan) {
	fmt.Print(planText(plan))
}

// planText is the plan as one string, shared by the CLI and the mcp face.
func planText(plan *playbook.Plan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "playbook for %s (host %s)\n", plan.Target, plan.Host)
	for _, stage := range plan.Stages {
		line := fmt.Sprintf("  %-8s %-8s", stage.Name, stage.Status)
		if stage.Summary != "" {
			line += " " + stage.Summary
		}
		if stage.Note != "" {
			line += " (" + stage.Note + ")"
		}
		b.WriteString(line + "\n")
		if stage.Output != "" {
			fmt.Fprintf(&b, "           log %s\n", stage.Output)
		}
	}
	return b.String()
}

// driveTool runs one stage against the real tool registry: translate the
// stage's arguments the same way the CLI flags would have, then run the
// tool under the stage's context.
func driveTool(ctx context.Context, stage playbook.Stage) (string, error) {
	var chosen Tool
	for _, t := range tools() {
		if t.Name() == stage.Tool {
			chosen = t
			break
		}
	}
	if chosen == nil {
		return "", fmt.Errorf("no tool named %s", stage.Tool)
	}
	spec, err := chosen.Translate(stage.Args)
	if err != nil {
		return "", fmt.Errorf("%s: %w", stage.Name, err)
	}
	if runner, ok := chosen.(interface {
		RunContext(context.Context, operation.Spec) (string, error)
	}); ok {
		return runner.RunContext(ctx, spec)
	}
	return chosen.Run(spec)
}

// engagementTargetHost is the host an open engagement names, for callers
// that need it before the plan exists.
func engagementTargetHost() string {
	e, ok := recon.Active()
	if !ok {
		return ""
	}
	if parsed, err := url.Parse(e.Target); err == nil && parsed.Hostname() != "" {
		return parsed.Hostname()
	}
	return filepath.Base(stateDir())
}
