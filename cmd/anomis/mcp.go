// mcp.go: the serve command. Speaks the Model Context Protocol over stdio
// (JSON-RPC 2.0, line-delimited), so any MCP client can list the tool set
// and call it: the same schemas, the same scope gate, the same rate budget
// and the same receipt trail the CLI enforces. The engagement persisted on
// disk is loaded once at startup; an engagement opened through the server
// stays in this process for the server's life.
package main

import (
	"anomis/internal/anerr"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"anomis/harness/playbook"
	"anomis/harness/recon"
	"time"
)

// mcpVersions lists the protocol revisions this server speaks; the newest
// is what it answers with when a client asks for something else.
var mcpVersions = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
}

const mcpLatest = "2025-06-18"

// engageSchema is the MCP input schema for the engage tool. The CLI spells
// the flags user-agent, request-cap and allow-private; MCP arguments are
// snake_case like every tool schema's properties.
func engageSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"mode": map[string]any{
				"type":        "string",
				"enum":        []string{"init", "open", "show", "close", "list", "resume"},
				"description": "init creates an engagement object (scope, rules, ledger, findings and receipts under one directory) and opens it; open starts or replaces the engagement without an object; show prints it; close stops it; list lists the objects; resume reopens one",
			},
			"rules": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "a rule of engagement, recorded and carried with the receipts",
			},
			"dir": map[string]any{
				"type":        "string",
				"description": "the engagement object's directory, for resume",
			},
			"target": map[string]any{
				"type":        "string",
				"description": "the engagement's base url; with no inscope, this host and its subdomains",
			},
			"objective": map[string]any{
				"type":        "string",
				"description": "recorded on the receipts, never enforced",
			},
			"user_agent": map[string]any{
				"type":        "string",
				"description": "the identifier every request the run sends must carry",
			},
			"rpm": map[string]any{
				"type":        "integer",
				"description": "requests per rolling 60s window, 0 uncapped",
			},
			"request_cap": map[string]any{
				"type":        "integer",
				"description": "total request ceiling for the engagement, 0 uncapped",
			},
			"allow_private": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "a loopback or private-address target the operator explicitly authorizes, as host, host:port or cidr",
			},
			"inscope": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "allowlist token: host, .suffix or host:port",
			},
			"outscope": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "denylist token, always wins",
			},
		},
	}
}

// engageCall drives the engagement the way the engage command does, so an
// MCP client opens the same gate the CLI would.
func engageCall(args map[string]any) (string, error) {
	mode, _ := args["mode"].(string)
	switch mode {
	case "":
		return "", fmt.Errorf("give mode: init, open, show, close, list or resume")
	case "show":
		e, ok := recon.Active()
		if !ok {
			return "no engagement open", nil
		}
		out := fmt.Sprintf("target %s\nobjective %s\nin-scope %v\nout-of-scope %v\nrpm %d cap %d",
			e.Target, e.Objective, e.InScope, e.OutScope, e.RPM, e.RequestCap)
		if len(e.Rules) > 0 {
			out += fmt.Sprintf("\nrules of engagement %v", e.Rules)
		}
		if e.Dir != "" {
			out += fmt.Sprintf("\nobject %s", e.Dir)
		}
		return out, nil
	case "close":
		recon.Stop()
		return "engagement closed; the receipt trail stays on disk", nil
	case "list":
		list, err := recon.List()
		if err != nil {
			return "", err
		}
		if len(list) == 0 {
			return "no engagement objects yet; create one with mode init", nil
		}
		var b strings.Builder
		for _, e := range list {
			state := ""
			if e.Active {
				state = " [open]"
			}
			fmt.Fprintf(&b, "%s %s%s\n", filepath.Base(e.Dir), e.Target, state)
			if e.Objective != "" {
				fmt.Fprintf(&b, "  objective %s\n", e.Objective)
			}
			if len(e.Rules) > 0 {
				fmt.Fprintf(&b, "  rules %v\n", e.Rules)
			}
		}
		return strings.TrimRight(b.String(), "\n"), nil
	case "resume":
		dir, _ := args["dir"].(string)
		e, err := recon.Resume(dir)
		if err != nil {
			return "", err
		}
		return fmt.Sprintf("engagement resumed: %s\nobject %s", e.Target, e.Dir), nil
	}
	target, _ := args["target"].(string)
	objective, _ := args["objective"].(string)
	userAgent, _ := args["user_agent"].(string)
	ins := stringList(args["inscope"])
	outs := stringList(args["outscope"])
	priv := stringList(args["allow_private"])
	rules := stringList(args["rules"])
	if strings.TrimSpace(target) == "" && len(ins) == 0 {
		return "", fmt.Errorf("give target or at least one inscope token")
	}
	e := recon.Engagement{
		Target:       target,
		Objective:    objective,
		InScope:      ins,
		OutScope:     outs,
		UserAgent:    userAgent,
		RPM:          intArg(args["rpm"]),
		RequestCap:   intArg(args["request_cap"]),
		AllowPrivate: priv,
		Rules:        rules,
	}
	if mode == "init" {
		created, err := recon.Create(e)
		if err != nil {
			return "", err
		}
		out := fmt.Sprintf("engagement object %s\nengagement open: %s", created.Dir, created.Target)
		if created.RPM > 0 || created.RequestCap > 0 {
			out += fmt.Sprintf("\nbudget: rpm %d, request cap %d", created.RPM, created.RequestCap)
		}
		return out, nil
	}
	if err := recon.SetActive(e); err != nil {
		return "", err
	}
	out := "engagement open: " + e.Target
	if e.RPM > 0 || e.RequestCap > 0 {
		out += fmt.Sprintf("\nbudget: rpm %d, request cap %d", e.RPM, e.RequestCap)
	}
	return out, nil
}

// stringList reads an array-of-strings argument (JSON gives []any).
func stringList(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// intArg reads an integer argument (JSON gives float64).
func intArg(v any) int {
	if n, ok := v.(float64); ok {
		return int(n)
	}
	return 0
}

// serve answers MCP requests on stdin until the client closes the stream.
// One request at a time, like the CLI: a long scan blocks the next call
// until the async job surface lands.
func serve() {
	hydrate()
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 64*1024), 32*1024*1024)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	enc := json.NewEncoder(out)

	type request struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}

	answer := func(id json.RawMessage, result any) {
		_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
		_ = out.Flush()
	}
	fail := func(id json.RawMessage, code int, msg string) {
		_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
		_ = out.Flush()
	}
	text := func(s string) []map[string]any {
		return []map[string]any{{"type": "text", "text": s}}
	}
	// answerErr answers a tool call that failed: the story in prose for
	// the model, and the kind for the client to branch on. A refusal (the
	// scope gate said no) and a failure (a dependency broke) are different
	// shapes of answer, and parsing prose to tell them apart is a hack.
	// Plain errors ride as internal.
	answerErr := func(id json.RawMessage, err error) {
		msg := map[string]any{"content": text(err.Error()), "isError": true}
		if kind := anerr.KindOf(err); kind != anerr.KindInternal {
			msg["errorKind"] = kind
		}
		answer(id, msg)
	}

	for in.Scan() {
		line := bytes.TrimSpace(in.Bytes())
		if len(line) == 0 {
			continue
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			fail(json.RawMessage("null"), -32700, "parse error")
			continue
		}
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue // a notification: initialized, cancelled; nothing to answer
		}
		switch req.Method {
		case "initialize":
			var p struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			_ = json.Unmarshal(req.Params, &p)
			ver := mcpLatest
			if mcpVersions[p.ProtocolVersion] {
				ver = p.ProtocolVersion
			}
			answer(req.ID, map[string]any{
				"protocolVersion": ver,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "anomis", "version": version},
			})
		case "tools/list":
			list := make([]map[string]any, 0, len(tools())+1)
			for _, t := range tools() {
				list = append(list, map[string]any{
					"name":        t.Name(),
					"description": t.Description(),
					"inputSchema": t.Schema(),
				})
			}
			list = append(list, map[string]any{
				"name":        "engage",
				"description": "init, open, show, close, list or resume engagements; open one before any request-bearing tool",
				"inputSchema": engageSchema(),
			})
			list = append(list, map[string]any{
				"name":        "playbook",
				"description": "run the engagement's recon chain (probe, enum, ports, nuclei, finding) as one resumable plan, or read where each stage stands",
				"inputSchema": playbookSchema(),
			})
			list = append(list, map[string]any{
				"name":        "audit",
				"description": "pack the engagement's evidence (record, playbook, receipts, findings, coverage) into one verified zip and return its path",
				"inputSchema": auditSchema(),
			})
			answer(req.ID, map[string]any{"tools": list})
		case "tools/call":
			var p struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			}
			if err := json.Unmarshal(req.Params, &p); err != nil {
				fail(req.ID, -32602, "invalid params")
				continue
			}
			if p.Name == "engage" {
				result, err := engageCall(p.Arguments)
				if err != nil {
					answerErr(req.ID, err)
					continue
				}
				answer(req.ID, map[string]any{"content": text(result)})
				continue
			}
			if p.Name == "playbook" {
				result, err := playbookCall(p.Arguments)
				if err != nil {
					answerErr(req.ID, err)
					continue
				}
				answer(req.ID, map[string]any{"content": text(result)})
				continue
			}
			if p.Name == "audit" {
				result, err := auditCall(p.Arguments)
				if err != nil {
					answerErr(req.ID, err)
					continue
				}
				answer(req.ID, map[string]any{"content": text(result)})
				continue
			}
			var found Tool
			for _, t := range tools() {
				if t.Name() == p.Name {
					found = t
					break
				}
			}
			if found == nil {
				fail(req.ID, -32602, "unknown tool: "+p.Name)
				continue
			}
			spec, terr := found.Translate(p.Arguments)
			if terr != nil {
				answerErr(req.ID, terr)
				continue
			}
			result, rerr := found.Run(spec)
			if rerr != nil {
				answerErr(req.ID, rerr)
				continue
			}
			answer(req.ID, map[string]any{"content": text(result)})
		case "ping":
			answer(req.ID, map[string]any{})
		default:
			fail(req.ID, -32601, "method not found: "+req.Method)
		}
	}
}

// playbookSchema is the MCP input schema for the playbook tool.
func playbookSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"mode": map[string]any{
				"type":        "string",
				"enum":        []string{"run", "status"},
				"default":     "run",
				"description": "run carries the chain as far as it goes and resumes from the checkpoint; status prints where each stage stands",
			},
			"stage": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "run only these stages (repeatable)",
			},
			"skip": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "skip these stages (repeatable)",
			},
			"fresh": map[string]any{
				"type":        "boolean",
				"description": "re-run stages that are already done",
			},
			"timeout": map[string]any{
				"type":        "integer",
				"description": "per-stage timeout in seconds, default 1800",
			},
		},
	}
}

// playbookCall drives the chain the way the playbook command does, so an
// MCP client resumes the same checkpoint the CLI wrote.
func playbookCall(args map[string]any) (string, error) {
	e, ok := recon.Active()
	if !ok {
		return "", playbook.ErrNoEngagement
	}
	mode, _ := args["mode"].(string)
	plan, found, err := playbook.Load(stateDir())
	if err != nil {
		return "", err
	}
	if !found {
		plan = playbook.NewPlan(e.Target, playbook.HostOf(e.Target, e.InScope))
	}
	if mode == "status" {
		return planText(plan), nil
	}
	opts := playbook.Options{
		Only:    stringList(args["stage"]),
		Skip:    stringList(args["skip"]),
		Fresh:   boolArg(args["fresh"]),
		Timeout: time.Duration(intArg(args["timeout"])) * time.Second,
	}
	if opts.Timeout == 0 {
		opts.Timeout = 1800 * time.Second
	}
	if err := plan.Run(context.Background(), stateDir(), driveTool, opts); err != nil {
		return "", err
	}
	out := planText(plan)
	if plan.AllDone() {
		out += "\nplaybook complete; the stage logs and the receipt trail are under the engagement"
	} else {
		out += "\nplaybook paused; call again to resume from the checkpoint"
	}
	return out, nil
}

// boolArg reads a boolean argument.
func boolArg(v any) bool {
	b, _ := v.(bool)
	return b
}

// auditSchema is the MCP input schema for the audit tool.
func auditSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"out": map[string]any{
				"type":        "string",
				"description": "where the pack lands; default beside the engagement object",
			},
		},
	}
}

// auditCall packs the engagement's evidence the way the audit command does.
func auditCall(args map[string]any) (string, error) {
	e, ok := recon.Active()
	if !ok {
		return "", playbook.ErrNoEngagement
	}
	out, _ := args["out"].(string)
	packPath, files, err := packEvidence(e, out)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("evidence pack: %s\nfiles: %d (verified against the manifest)", packPath, files), nil
}
