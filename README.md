<p align="center"><img src="assets/logo.png" width="420" alt="Anomis"></p>

# anomis

[![Release](https://img.shields.io/github/v/release/EmperorMK/anomis)](https://github.com/EmperorMK/anomis/releases)
[![Go](https://img.shields.io/badge/go-1.27-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![Platforms](https://img.shields.io/badge/linux%20%7C%20macos-amd64%20%7C%20arm64-blue)](#quickstart)
[![License: PolyForm Noncommercial 1.0.0](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-lightgrey)](LICENSE)

Anomis is a drivable CLI carrying Ceraa's security tool set: the same twelve
tool schemas, the same scope gate, the same rate budget and the same receipt
trail, driven from a terminal instead of a chat. It lives in its own repo so
the binary stays small and the bot stays out of the build, and Ceraa can use
it as an opt-in plugin addon (shelling out to the `anomis` binary keeps the
two fully decoupled), but anyone can drive it standalone. The same tool set
is also served over MCP (`anomis serve`), so an agent and a human at a
terminal work under exactly the same rules.

The twelve tools: `probe`, `scan-secrets`, `auth`, `cred`, `sweep`, `nuclei`,
`finding`, `ledger`, `ports`, `enum`, `ldap`, `kerb`. Around them sit
`playbook` (the recon chain as one resumable plan), `audit` (the engagement
evidence packed into one verified zip), `init` and `engage` (the engagement
object and its gate).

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
budget and rules, and every request lands in the receipt trail:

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

## The engagement

With no engagement open, `probe` and `scan-secrets` refuse and every
request-bearing command is refused, not dialed. `--allow-private` exists so a
lab box or loopback target can be authorized explicitly, host by host.
`--outscope` always wins. The engagement record is persisted by the recon
package itself, so a fresh process inherits the same authorization.

An object created with `init` gathers the run under one directory: the
ledger, the findings and the receipt trail land inside it, `engage show`
names it, and `engage resume <directory>` reopens the engagement it recorded
after a close or a restart. `engage list` shows what exists. A bare
engagement without an object directory is `anomis engage open --target
https://example.com --rpm 60`.

Refusals are typed, so a calling client can branch on them: scope refusals,
no-engagement, rate-limited, budget-exhausted and bad-input carry distinct
kinds on the CLI (exit code 2) and as `errorKind` on the MCP face.

## The CLI shape

Flags are generated from each tool's own schema, one flag per property, so
the CLI and the tool schemas never drift. Modes can be given as the first
word (`anomis finding list`) or as `--mode list`. Arrays repeat
(`--ports 443 --ports 8443`), object-ish arguments take JSON or plain text
(`probe --body '{"user":"x"}'`).

`anomis help` lists every command with its one-liner; `anomis probe --help`
prints the tool's own description and full flag list. `anomis serve` speaks
the Model Context Protocol over stdio with the same schemas, gate, budget
and receipt trail.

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
  engagement record, the receipt trail and the findings persist across runs.
- Cookie values never leave the machine; `auth` stores sessions under the
  data directory.
- Receipts land in `$ANOMIS_HOME/recon/...` as JSON; `ledger replay` can
  re-fire a recorded request with one thing changed.
- Every request carries an honest user-agent naming anomis and its version,
  unless the engagement declares its own identity, which every surface then
  honors.

## License

PolyForm Noncommercial License 1.0.0, see [LICENSE](LICENSE).
