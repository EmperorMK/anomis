package main

// audit.go wires the evidence pack: one zip holding everything the
// engagement produced, sealed with a SHA256SUMS manifest, verified before
// it is called done. The pack is what gets handed over at the end of an
// engagement; a handover that cannot be checked is a story, not evidence.

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"anomis/harness/audit"
	"anomis/harness/findings"
	"anomis/harness/recon"
)

// auditCmd packs the engagement's evidence.
func auditCmd(argv []string) {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	out := fs.String("out", "", "where the pack lands (default: beside the engagement)")
	if err := fs.Parse(argv); err != nil {
		os.Exit(2) // the flag package printed the problem
	}
	e, ok := recon.Active()
	if !ok {
		fmt.Fprintln(os.Stderr, "anomis audit: no active engagement: open one with anomis init or engage resume")
		os.Exit(2)
	}
	if e.Dir == "" {
		fmt.Fprintln(os.Stderr, "anomis audit: the active engagement carries no object directory")
		os.Exit(2)
	}

	packPath, files, err := packEvidence(e, *out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "anomis audit: "+err.Error())
		os.Exit(1)
	}
	fmt.Printf("evidence pack: %s\n", packPath)
	fmt.Printf("files: %d (verified against the manifest)\n", files)
}

// packEvidence gathers the engagement's evidence, packs it and verifies it
// before it is called done: the manifest is written from the same bytes, so
// verification should never fail, and if it does the pack goes in the bin
// rather than to a handover. Shared by the CLI and the MCP face.
func packEvidence(e recon.Engagement, out string) (string, int, error) {
	packPath := out
	if packPath == "" {
		packPath = filepath.Join(e.Dir, fmt.Sprintf("audit-%s.zip", time.Now().UTC().Format("20060102T150405")))
	}
	entries, err := gather(e.Dir)
	if err != nil {
		return "", 0, err
	}
	manifest, err := audit.Pack(entries, packPath)
	if err != nil {
		return "", 0, err
	}
	if _, err := audit.Verify(packPath); err != nil {
		os.Remove(packPath)
		return "", 0, fmt.Errorf("the pack failed its own verification: %w", err)
	}
	return packPath, len(strings.Split(strings.TrimSpace(manifest), "\n")), nil
}

// gather collects the engagement's evidence as pack entries, named
// relative to the object directory.
func gather(dir string) ([]audit.Entry, error) {
	var entries []audit.Entry

	// The engagement record itself: the target, scope, rules and budget.
	for _, name := range []string{"engagement.json", "playbook.json"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			if os.IsNotExist(err) && name == "playbook.json" {
				continue // no playbook was run
			}
			return nil, fmt.Errorf("reading %s: %w", name, err)
		}
		entries = append(entries, audit.Entry{Name: name, Data: data})
	}

	// The playbook stage logs.
	stageLogs, err := dirFiles(filepath.Join(dir, "playbook"), ".log")
	if err != nil {
		return nil, err
	}
	for _, name := range stageLogs {
		data, err := os.ReadFile(filepath.Join(dir, "playbook", name))
		if err != nil {
			return nil, fmt.Errorf("reading the playbook log %s: %w", name, err)
		}
		entries = append(entries, audit.Entry{Name: "playbook/" + name, Data: data})
	}

	// The receipt trail.
	receipts, err := dirFiles(filepath.Join(dir, "receipts"), ".json")
	if err != nil {
		return nil, err
	}
	for _, name := range receipts {
		data, err := os.ReadFile(filepath.Join(dir, "receipts", name))
		if err != nil {
			return nil, fmt.Errorf("reading the receipt %s: %w", name, err)
		}
		entries = append(entries, audit.Entry{Name: "receipts/" + name, Data: data})
	}

	// The findings: the machine export and the rendered report. The
	// report is rendered into the store beside the findings, the way
	// finding --report does, then read back for the pack.
	store, err := findings.Open(filepath.Join(dir, "findings"))
	if err != nil {
		return nil, fmt.Errorf("opening the findings: %w", err)
	}
	list, err := store.List()
	if err != nil {
		return nil, fmt.Errorf("reading the findings: %w", err)
	}
	if len(list) > 0 {
		export, err := json.MarshalIndent(list, "", "  ")
		if err != nil {
			return nil, err
		}
		entries = append(entries, audit.Entry{Name: "findings.json", Data: export})
		report, err := store.WriteReport("md")
		if err != nil {
			return nil, fmt.Errorf("rendering the report: %w", err)
		}
		data, err := os.ReadFile(report)
		if err != nil {
			return nil, fmt.Errorf("reading the rendered report: %w", err)
		}
		entries = append(entries, audit.Entry{Name: "report.md", Data: data})
	}

	// The coverage ledger, when the engagement recorded any.
	coverage, err := dirFiles(filepath.Join(dir, "coverage"), ".json")
	if err != nil {
		return nil, err
	}
	for _, name := range coverage {
		data, err := os.ReadFile(filepath.Join(dir, "coverage", name))
		if err != nil {
			return nil, fmt.Errorf("reading the coverage ledger %s: %w", name, err)
		}
		entries = append(entries, audit.Entry{Name: "coverage/" + name, Data: data})
	}

	if len(entries) == 0 {
		return nil, fmt.Errorf("the engagement holds no evidence yet")
	}
	return entries, nil
}

// dirFiles lists one directory's files carrying the suffix, sorted.
func dirFiles(dir, suffix string) ([]string, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*"+suffix))
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(matches))
	for _, m := range matches {
		names = append(names, filepath.Base(m))
	}
	return names, nil
}
