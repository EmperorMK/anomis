// mcp.go: the serve command. Speaks the Model Context Protocol over stdio
// (JSON-RPC 2.0, line-delimited), so any MCP client can list the tool set
// and call it: the same schemas, the same scope gate, the same rate budget
// and the same receipt trail the CLI enforces. The engagement persisted on
// disk is loaded once at startup; an engagement opened through the server
// stays in this process for the server's life.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"anomis/harness/recon"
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
				"enum":        []string{"open", "show", "close"},
				"description": "open starts or replaces the engagement, show prints it, close stops it; the receipt trail stays on disk",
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
		return "", fmt.Errorf("give mode: open, show or close")
	case "show":
		e, ok := recon.Active()
		if !ok {
			return "no engagement open", nil
		}
		return fmt.Sprintf("target %s\nobjective %s\nin-scope %v\nout-of-scope %v\nrpm %d cap %d",
			e.Target, e.Objective, e.InScope, e.OutScope, e.RPM, e.RequestCap), nil
	case "close":
		recon.Stop()
		return "engagement closed; the receipt trail stays on disk", nil
	}
	target, _ := args["target"].(string)
	objective, _ := args["objective"].(string)
	userAgent, _ := args["user_agent"].(string)
	ins := stringList(args["inscope"])
	outs := stringList(args["outscope"])
	priv := stringList(args["allow_private"])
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
				"description": "open, show or close the engagement the gate enforces; open it before any request-bearing tool",
				"inputSchema": engageSchema(),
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
					answer(req.ID, map[string]any{"content": text(err.Error()), "isError": true})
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
				answer(req.ID, map[string]any{"content": text(terr.Error()), "isError": true})
				continue
			}
			result, rerr := found.Run(spec)
			if rerr != nil {
				answer(req.ID, map[string]any{"content": text(rerr.Error()), "isError": true})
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
