// Command anomis is a drivable CLI carrying the security tool set: the same
// schemas, the same scope gate, the same rate budget and the same receipt
// trail the harness enforces, driven from a terminal instead of a chat.
//
// Every tool command maps one flag per schema property, the engagement is
// opened once and persisted by the recon package itself, and every request
// still lands in the receipt trail.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"anomis/harness/operation"
	"anomis/harness/recon"
	"anomis/harness/tool"
	"anomis/internal/build"
)

// version is the display form of the single build version, with the v
// prefix humans expect. The release build injects build.Version at link
// time; see internal/build.
var version = "v" + build.Version

// Tool is the surface every tool command drives.
type Tool interface {
	Name() string
	Description() string
	Schema() map[string]any
	Translate(map[string]any) (operation.Spec, error)
	Run(operation.Spec) (string, error)
}

func tools() []Tool {
	return []Tool{
		&tool.ProbeTool{},
		&tool.ScanSecretsTool{},
		&tool.AuthTool{},
		&tool.CredTool{},
		&tool.SweepTool{},
		&tool.NucleiTool{},
		&tool.FindingTool{},
		&tool.LedgerTool{},
		&tool.PortsTool{},
		&tool.EnumTool{},
		&tool.LDAPTool{},
		&tool.KerbTool{},
	}
}

// commandName maps the tool name to the CLI spelling.
func commandName(t Tool) string {
	name := t.Name()
	if name == "scan_secrets" {
		return "scan-secrets"
	}
	return name
}

// multiFlag collects repeated string flags.
type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ", ") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// setters holds the per-flag apply functions, filled before parsing runs.
var setters map[string]func()

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "init":
		initCmd(os.Args[2:])
		return
	case "engage":
		engage(os.Args[2:])
		return
	case "playbook":
		playbookCmd(os.Args[2:])
	case "audit":
		auditCmd(os.Args[2:])
		return
	case "serve":
		serve()
		return
	case "version":
		fmt.Println("anomis " + version)
		return
	case "help", "-h", "--help":
		usage()
		return
	}
	for _, t := range tools() {
		if commandName(t) == os.Args[1] || t.Name() == os.Args[1] {
			runTool(t, os.Args[2:])
			return
		}
	}
	fmt.Fprintf(os.Stderr, "anomis: unknown command %q\n\n", os.Args[1])
	usage()
	os.Exit(2)
}

func usage() {
	fmt.Println("anomis " + version + " - the security tool set, drivable from a terminal")
	fmt.Println()
	fmt.Println("usage: anomis <command> [arguments]")
	fmt.Println()
	fmt.Println("commands:")
	for _, t := range tools() {
		fmt.Printf("  %-13s %s\n", commandName(t), firstSentence(t.Description()))
	}
	fmt.Printf("  %-13s %s\n", "playbook", "run the probe, enum, ports, nuclei, finding chain as one resumable plan")
	fmt.Printf("  %-13s %s\n", "audit", "pack the engagement's evidence into one verified zip")
	fmt.Printf("  %-13s %s\n", "init", "create an engagement object: scope, rules, ledger, findings and receipts under one directory")
	fmt.Printf("  %-13s %s\n", "engage", "open, show, close, list or resume engagements; the gate enforces the open one")
	fmt.Printf("  %-13s %s\n", "serve", "speak the model context protocol (mcp) over stdio")
	fmt.Printf("  %-13s %s\n", "version", "print the version")
	fmt.Println()
	fmt.Println("an engagement must be open before probe, scan-secrets or any")
	fmt.Println("request-bearing command will fire. anomis init https://example.com creates")
	fmt.Println("the engagement object and opens it; anomis engage open opens one without an object.")
}

func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i >= 0 {
		return s[:i+1]
	}
	return s
}

// runTool builds the flag set from the tool's own schema, translates the
// parsed arguments and runs the tool.
func runTool(t Tool, argv []string) {
	schema := t.Schema()
	props, _ := schema["properties"].(map[string]any)
	fs := flag.NewFlagSet(commandName(t), flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: anomis %s [arguments]\n\n%s\n\nflags:\n", commandName(t), t.Description())
		order := make([]string, 0, len(props))
		for k := range props {
			order = append(order, k)
		}
		sort.Strings(order)
		for _, k := range order {
			p, _ := props[k].(map[string]any)
			kind, _ := p["type"].(string)
			desc, _ := p["description"].(string)
			fmt.Fprintf(os.Stderr, "  --%s (%s) %s\n", k, kind, desc)
		}
		if _, ok := props["mode"]; ok {
			fmt.Fprintln(os.Stderr, "  the mode may also be given as the first argument")
		}
	}

	args := map[string]any{}
	seen := map[string]bool{}
	setters = map[string]func(){}

	var register func(name string, prop map[string]any)
	register = func(name string, prop map[string]any) {
		kind, _ := prop["type"].(string)
		desc, _ := prop["description"].(string)
		switch kind {
		case "integer":
			v := fs.Int64(name, 0, desc)
			setters[name] = func() {
				if seen[name] {
					args[name] = float64(*v)
				}
			}
		case "boolean":
			v := fs.Bool(name, false, desc)
			setters[name] = func() {
				if seen[name] {
					args[name] = *v
				}
			}
		case "array":
			v := &multiFlag{}
			fs.Var(v, name, desc+" (repeatable)")
			items, _ := prop["items"].(map[string]any)
			itemKind, _ := items["type"].(string)
			setters[name] = func() {
				if seen[name] && len(*v) > 0 {
					out := make([]any, 0, len(*v))
					for _, s := range *v {
						if itemKind == "integer" {
							n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
							if err != nil {
								fmt.Fprintf(os.Stderr, "anomis: --%s wants numbers, got %q\n", name, s)
								os.Exit(2)
							}
							out = append(out, n)
							continue
						}
						out = append(out, s)
					}
					args[name] = out
				}
			}
		case "object", "":
			v := fs.String(name, "", desc+" (JSON object, or plain text for body)")
			setters[name] = func() {
				if seen[name] {
					s := strings.TrimSpace(*v)
					if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
						var parsed any
						if err := json.Unmarshal([]byte(s), &parsed); err == nil {
							args[name] = parsed
							return
						}
					}
					args[name] = *v
				}
			}
		default:
			v := fs.String(name, "", desc)
			setters[name] = func() {
				if seen[name] {
					args[name] = *v
				}
			}
		}
	}
	for name, raw := range props {
		prop, _ := raw.(map[string]any)
		register(name, prop)
	}

	// Pull the mode out as a positional word when it is one.
	if modeProp, ok := props["mode"].(map[string]any); ok {
		if len(argv) > 0 && !strings.HasPrefix(argv[0], "-") {
			enum, _ := modeProp["enum"].([]string)
			for _, m := range enum {
				if argv[0] == m {
					args["mode"] = m
					argv = argv[1:]
					break
				}
			}
		}
	}
	if err := fs.Parse(argv); err != nil {
		os.Exit(2)
	}
	fs.Visit(func(f *flag.Flag) { seen[f.Name] = true })
	for _, apply := range setters {
		apply()
	}

	hydrate()
	spec, err := t.Translate(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "anomis %s: %v\n", commandName(t), err)
		os.Exit(2)
	}
	out, err := t.Run(spec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "anomis %s: %v\n", commandName(t), err)
		os.Exit(1)
	}
	fmt.Println(out)
}

// initArgs splits an init command line so the target may sit anywhere in
// it. The flag package stops at the first positional argument, so a natural
// "anomis init https://example.com --objective x" would swallow everything
// after the url; this pulls the bare positional out and hands the flags
// through first, the target rejoining as the one positional flag.Parse
// leaves. --flag=value forms need no lookahead.
var initValueFlags = map[string]bool{
	"target": true, "objective": true, "user-agent": true,
	"rpm": true, "request-cap": true,
	"allow-private": true, "inscope": true, "outscope": true, "rule": true,
}

func initArgs(argv []string) []string {
	flags := make([]string, 0, len(argv))
	var positional []string
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if !strings.HasPrefix(arg, "-") {
			positional = append(positional, arg)
			continue
		}
		flags = append(flags, arg)
		name := strings.TrimLeft(arg, "-")
		if value, has := strings.CutPrefix(name, "="); has {
			_ = value
			continue
		}
		if strings.Contains(arg, "=") {
			continue
		}
		name = strings.TrimLeft(name, "-")
		if initValueFlags[name] && i+1 < len(argv) {
			i++
			flags = append(flags, argv[i])
		}
	}
	return append(flags, positional...)
}

// initCmd creates an engagement object and opens the engagement it carries.
// The flags match engage open, plus --rule for the operator's rules of
// engagement. Everything the run produces, the ledger, findings and the
// receipt trail, then lands inside the object's directory.
func initCmd(argv []string) {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	target := fs.String("target", "", "the engagement's base url; also accepted as the bare argument")
	objective := fs.String("objective", "", "recorded on the receipts, never enforced")
	userAgent := fs.String("user-agent", "", "the identifier every request the run sends must carry")
	rpm := fs.Int64("rpm", 0, "requests per rolling 60s window, 0 uncapped")
	capacity := fs.Int64("request-cap", 0, "total request ceiling for the engagement, 0 uncapped")
	var allowPrivate multiFlag
	fs.Var(&allowPrivate, "allow-private", "a loopback or private-address target the operator explicitly authorizes, as host, host:port or cidr (repeatable)")
	var ins, outs, rules multiFlag
	fs.Var(&ins, "inscope", "allowlist token: host, .suffix or host:port (repeatable)")
	fs.Var(&outs, "outscope", "denylist token, always wins (repeatable)")
	fs.Var(&rules, "rule", "a rule of engagement, recorded and carried with the receipts (repeatable)")
	if err := fs.Parse(initArgs(argv)); err != nil {
		os.Exit(2)
	}
	if *target == "" && fs.NArg() > 0 {
		*target = fs.Arg(0)
	}
	e := recon.Engagement{
		Target:       *target,
		Objective:    *objective,
		InScope:      []string(ins),
		OutScope:     []string(outs),
		UserAgent:    *userAgent,
		RPM:          int(*rpm),
		RequestCap:   int(*capacity),
		AllowPrivate: []string(allowPrivate),
		Rules:        []string(rules),
	}
	created, err := recon.Create(e)
	if err != nil {
		fmt.Fprintf(os.Stderr, "anomis init: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("engagement object %s\nengagement open: %s\n", created.Dir, created.Target)
	if created.RPM > 0 || created.RequestCap > 0 {
		fmt.Printf("budget: rpm %d, request cap %d\n", created.RPM, created.RequestCap)
	}
}

// hydrate loads the engagement the recon package persisted, so a fresh
// process sees the same authorization, budgets record and egress grant the
// open wrote. The engagement is opened once with anomis engage open.
func hydrate() {
	if e, ok := recon.Active(); ok {
		_ = recon.SetActive(e)
	}
}

func engage(argv []string) {
	if len(argv) == 0 {
		fmt.Fprintln(os.Stderr, "usage: anomis engage open|show|close|list|resume [arguments]")
		os.Exit(2)
	}
	switch argv[0] {
	case "open":
		engageOpen(argv[1:])
	case "show":
		e, ok := recon.Active()
		if !ok {
			fmt.Println("no engagement open")
			return
		}
		fmt.Printf("target %s\nobjective %s\nin-scope %v\nout-of-scope %v\nrpm %d cap %d\n",
			e.Target, e.Objective, e.InScope, e.OutScope, e.RPM, e.RequestCap)
		if len(e.Rules) > 0 {
			fmt.Printf("rules of engagement %v\n", e.Rules)
		}
		if e.Dir != "" {
			fmt.Printf("object %s\n", e.Dir)
		}
	case "list":
		list, err := recon.List()
		if err != nil {
			fmt.Fprintf(os.Stderr, "anomis engage list: %v\n", err)
			os.Exit(2)
		}
		if len(list) == 0 {
			fmt.Println("no engagement objects yet; create one with anomis init <target>")
			return
		}
		for _, e := range list {
			state := ""
			if e.Active {
				state = " [open]"
			}
			fmt.Printf("%s %s%s\n", filepath.Base(e.Dir), e.Target, state)
			if e.Objective != "" {
				fmt.Printf("  objective %s\n", e.Objective)
			}
			if len(e.Rules) > 0 {
				fmt.Printf("  rules %v\n", e.Rules)
			}
		}
	case "resume":
		if len(argv) < 2 {
			fmt.Fprintln(os.Stderr, "usage: anomis engage resume <directory>")
			os.Exit(2)
		}
		e, err := recon.Resume(argv[1])
		if err != nil {
			fmt.Fprintf(os.Stderr, "anomis engage resume: %v\n", err)
			os.Exit(2)
		}
		fmt.Printf("engagement resumed: %s\nobject %s\n", e.Target, e.Dir)
	case "close":
		recon.Stop()
		fmt.Println("engagement closed; the receipt trail stays on disk")
	default:
		fmt.Fprintf(os.Stderr, "anomis engage: unknown subcommand %q\n", argv[0])
		os.Exit(2)
	}
}

func engageOpen(argv []string) {
	fs := flag.NewFlagSet("engage open", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	target := fs.String("target", "", "the engagement's base url; with no --inscope, this host and its subdomains")
	objective := fs.String("objective", "", "recorded on the receipts, never enforced")
	userAgent := fs.String("user-agent", "", "the identifier every request the run sends must carry")
	rpm := fs.Int64("rpm", 0, "requests per rolling 60s window, 0 uncapped")
	capacity := fs.Int64("request-cap", 0, "total request ceiling for the engagement, 0 uncapped")
	var allowPrivate multiFlag
	fs.Var(&allowPrivate, "allow-private", "a loopback or private-address target the operator explicitly authorizes, as host, host:port or cidr (repeatable)")
	var ins, outs multiFlag
	fs.Var(&ins, "inscope", "allowlist token: host, .suffix or host:port (repeatable)")
	fs.Var(&outs, "outscope", "denylist token, always wins (repeatable)")
	if err := fs.Parse(argv); err != nil {
		os.Exit(2)
	}
	if strings.TrimSpace(*target) == "" && len(ins) == 0 {
		fmt.Fprintln(os.Stderr, "anomis engage open: give --target or at least one --inscope token")
		os.Exit(2)
	}
	e := recon.Engagement{
		Target:       *target,
		Objective:    *objective,
		InScope:      []string(ins),
		OutScope:     []string(outs),
		UserAgent:    *userAgent,
		RPM:          int(*rpm),
		RequestCap:   int(*capacity),
		AllowPrivate: []string(allowPrivate),
	}
	if err := recon.SetActive(e); err != nil {
		fmt.Fprintf(os.Stderr, "anomis engage open: %v\n", err)
		os.Exit(2)
	}
	fmt.Printf("engagement open: %s\n", e.Target)
	if e.RPM > 0 || e.RequestCap > 0 {
		fmt.Printf("budget: rpm %d, request cap %d\n", e.RPM, e.RequestCap)
	}
}
