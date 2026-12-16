<p align="center"><img src="assets/logo.png" width="420" alt="Anomis"></p>

# anomis

[![Release](https://img.shields.io/github/v/release/EmperorMK/anomis)](https://github.com/EmperorMK/anomis/releases)
[![Go](https://img.shields.io/badge/go-1.27-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Platforms](https://img.shields.io/badge/linux%20%7C%20macos-amd64%20%7C%20arm64-blue)](#quickstart)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-lightgrey)](LICENSE)

**Security tooling that refuses to fire outside an authorized engagement.**

Anomis is a standalone security assessment toolkit in one static Go binary.
It gives you twelve recon and assessment tools behind one scope gate, one
rate budget, and one receipt trail, so the rules of an engagement are
enforced by the tool itself instead of living in a note you hope everyone
remembered to read.

Drive it from a terminal, call it from a shell script or CI job, or serve it
over MCP (`anomis serve`) to any compatible client or AI agent. No companion
app, account, chat bot, or hosted service is required, and every surface
works under exactly the same rules: if a target is out of scope, Anomis
refuses before it dials.

## Why Anomis

Most security tools will happily fire at whatever you point them at. Anomis
starts from the opposite assumption: authorization first, traffic second.

- **Scope is enforced, not documented.** Open an engagement with its target,
  objective, rules, and rate budget. Request-bearing commands refuse to run
  outside it, and an explicit out-of-scope entry always wins.
- **Every request leaves a receipt.** What was sent, where, and what came
  back lands in a trail you can inspect, replay with one thing changed, and
  pack into a verified evidence zip with `anomis audit`.
- **Findings stay honest.** Record confirmed findings, ruled-out leads, and
  open proof gaps with evidence, counterarguments, and CVSS, then render the
  report from the same record.
- **Humans and agents share one discipline.** The CLI flags are generated
  from the same tool schemas the MCP server exposes, so a person at a
  terminal and an agent over MCP get identical tools, identical refusals,
  and identical receipts.
- **Refusals are typed.** Scope refusals, no-engagement, rate-limited,
  budget-exhausted, and bad-input carry distinct kinds, exit code 2 on the
  CLI and `errorKind` over MCP, so calling code can branch on them instead
  of parsing prose.

## The tools

| Tool | What it does |
| --- | --- |
| `probe` | Send one HTTP request and get the observation: status, timing, headers, redirect, body hash, and a receipt |
| `scan-secrets` | Audit a page and its same-origin JavaScript and source maps for embedded secrets and leaked keys |
| `sweep` | Walk site paths for content discovery, or mutate one parameter and report marker hits and response deltas |
| `ports` | Map the TCP ports of one host |
| `enum` | Passive collection from public sources |
| `nuclei` | Run Nuclei-format HTTP templates and report what matched |
| `auth` | Keep a logged-in session: log in, store it, replay requests with it; cookie values never leave the machine |
| `cred` | Test a list of credentials against a login endpoint |
| `ldap` | Read an Active Directory over LDAP or LDAPS: rootDSE, users, groups, computers, SPNs, and trusts |
| `kerb` | Ask a KDC for AS-REP replies and check candidate passwords against them offline |
| `finding` | Keep the finding record, with PoC, evidence, counterargument, CVSS, and verification verdicts |
| `ledger` | Track coverage, read the receipt trail, and replay recorded requests |

Around the twelve sit `init` and `engage` for the engagement itself,
`playbook` for running the probe, enum, ports, nuclei, and finding chain as
one resumable plan, and `audit` for packing the whole engagement record into
one verified zip.

## Quickstart

Install the latest release (linux and macos, amd64 and arm64; the installer
verifies the sha256 before installing to `~/.local/bin/anomis`):

```sh
curl -fsSL https://anomis.auxlo.xyz/install.sh | sh
```

Pin a version, or keep your shell profile untouched:

```sh
curl -fsSL https://anomis.auxlo.xyz/install.sh | sh -s -- 0.1.3
curl -fsSL https://anomis.auxlo.xyz/install.sh | sh -s -- --no-modify-path
```

Or build from source (Go 1.27; the build is low-memory on purpose, DWARF is
stripped at compile time so the linker never loads it, and the result is a
roughly 9 MB static binary):

```sh
git clone https://github.com/EmperorMK/anomis.git
cd anomis
GOMAXPROCS=1 GOGC=20 GOMEMLIMIT=1800MiB CGO_ENABLED=0 \
go build -p=1 -trimpath -buildvcs=false \
  -gcflags="all=-dwarf=false" \
  -ldflags="-s -w -X anomis/internal/build.Version=0.1.3" \
  -o bin/anomis ./cmd/anomis
```

A plain `go build` without the `-X` flag reports a `-dev` version instead of
pretending to be a release.

Then open an engagement and work inside it. This session is real output from
the v0.1.3 binary, run locally with no target contacted:

```console
$ anomis version
anomis v0.1.3
$ anomis init https://example.com --objective "authorized assessment" --rpm 60 --rule "no destructive requests"
engagement object engagements/example-com-20261216-0924
engagement open: https://example.com
budget: rpm 60, request cap 0
$ anomis engage show
target https://example.com
objective authorized assessment
in-scope []
out-of-scope []
rpm 60 cap 0
rules of engagement [no destructive requests]
object engagements/example-com-20261216-0924
$ anomis finding add --title "reflected xss" --severity medium
recorded finding reflected-xss-4ba57639
title: reflected xss
severity: medium
status: confirmed
$ anomis finding list
findings: 1
reflected-xss-4ba57639  medium  confirmed  reflected xss
$ anomis ledger list
coverage: 0 entries
history: 0 entries
$ anomis engage close
engagement closed; the receipt trail stays on disk
```

(The engagement directory name carries the date and time it was created, so
yours will differ.)

With an engagement open, the request-bearing tools fire under its scope,
budget, and rules, and every request lands in the receipt trail:

```sh
anomis probe --url https://example.com/
anomis scan-secrets --url https://example.com/
anomis ports --host example.com --ports 443
anomis sweep paths --url https://example.com --wordlist words.txt
anomis nuclei --url https://example.com
anomis playbook
anomis audit
```

Only point these at systems you are authorized to assess. The engagement is
the discipline, not a permission slip.

## Use it your way

**From the terminal.** `anomis help` lists every command with its one-liner,
and `anomis probe --help` prints a tool's own description and full flag
list. Flags are generated from each tool's schema, one flag per property, so
the CLI and the schemas never drift. Modes can be given as the first word
(`anomis finding list`) or as `--mode list`. Arrays repeat
(`--ports 443 --ports 8443`), and object-ish arguments take JSON or plain
text (`probe --body '{"user":"x"}'`).

**From scripts and automation.** Anomis is a single binary with typed
refusals and meaningful exit codes, so shell scripts, CI jobs, and other
programs can drive it directly and react to scope, budget, and input errors
without scraping prose.

**Over MCP.** `anomis serve` speaks the Model Context Protocol over stdio,
exposing the same twelve tools with the same gate, budget, and receipt
trail. Point any MCP client at it:

```json
{
  "mcpServers": {
    "anomis": {
      "command": "anomis",
      "args": ["serve"]
    }
  }
}
```

Whichever surface you choose, an engagement still has to be open before any
request-bearing tool will fire. That is the point.

## The engagement

With no engagement open, `probe` and `scan-secrets` refuse and every
request-bearing command is refused, not dialed. `--allow-private` exists so a
lab box or loopback target can be authorized explicitly, host by host.
`--outscope` always wins. The engagement record is persisted by Anomis
itself, so a fresh process inherits the same authorization.

An object created with `init` gathers the run under one directory: the
ledger, the findings, and the receipt trail land inside it, `engage show`
names it, and `engage resume <directory>` reopens the engagement it recorded
after a close or a restart. `engage list` shows what exists. A bare
engagement without an object directory is
`anomis engage open --target https://example.com --rpm 60`.

## Environment

| Variable | Meaning |
| --- | --- |
| `ANOMIS_HOME` | data directory root (engagement record, findings, ledger, receipts, sessions) |
| `ANOMIS_WORKSPACE` | workspace root for engagement objects (defaults to `~/anomis/workspace`) |
| `ANOMIS_ALLOW_PRIVATE_NET` | egress exception list, comma-separated, announced when used |
| `ANOMIS_FILES_DIR` | extracted-files directory (defaults beside the binary, never /tmp) |
| `ANOMIS_NUCLEI_TEMPLATES` | template directories, explicit path first; the embedded set always loads |

## Notes

- The rate budget (`--rpm`, `--request-cap`) binds within one process; the
  engagement record, the receipt trail, and the findings persist across runs.
- Cookie values never leave the machine; `auth` stores sessions under the
  data directory.
- Receipts land in `$ANOMIS_HOME/recon/...` as JSON; `ledger replay` can
  re-fire a recorded request with one thing changed.
- Every request carries an honest user-agent naming anomis and its version,
  unless the engagement declares its own identity, which every surface then
  honors.

## License

PolyForm Noncommercial License 1.0.0, see [LICENSE](LICENSE).
