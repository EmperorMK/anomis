<p align="center"><img src="assets/logo.png" width="420" alt="Anomis"></p>

# anomis

Anomis is a drivable CLI carrying Ceraa's security tool set: the same twelve
tool schemas, the same scope gate, the same rate budget and the same receipt
trail, driven from a terminal instead of a chat. It lives in its own repo so
the binary stays small and the bot stays out of the build, and Ceraa can use
it as an opt-in plugin addon (shelling out to the `anomis` binary keeps the
two fully decoupled) — but anyone can drive it standalone.

The twelve tools: `probe`, `scan-secrets`, `auth`, `cred`, `sweep`, `nuclei`,
`finding`, `ledger`, `ports`, `enum`, `ldap`, `kerb`.

## Install

`sh <(curl -sSL https://gitlab.com/emperormk01/anomis/-/raw/main/install.sh)` fetches the latest release, verifies its checksum and installs to `~/.local/bin`. Flags: `--packed` (UPX build), `--version vX.Y.Z`, `--bin DIR`.

Until the host repo is public, export GITLAB_TOKEN (api scope) first.

## Build

```sh
GOMAXPROCS=1 GOGC=20 GOMEMLIMIT=1800MiB CGO_ENABLED=0 \
go build -p=1 -trimpath -buildvcs=false \
  -gcflags="all=-dwarf=false" -ldflags="-s -w" -o bin/anomis ./cmd/anomis
```

The build is low-memory on purpose: DWARF is stripped at compile time so the
linker never loads it, and the result is a ~9 MB static binary.

## Quickstart

```sh
# an engagement object: scope, rules, ledger, findings and receipts under one directory
anomis init https://example.com \
  --objective "authorized assessment" --rpm 60 \
  --rule "no destructive requests"

# or a bare engagement, gate only, no object directory
anomis engage open --target https://example.com --rpm 60

# everything the run does passes the gate and lands in the receipt trail
anomis probe --url https://example.com/
anomis scan-secrets --url https://example.com/
anomis ports --host example.com --ports 443
anomis sweep paths --url https://example.com --wordlist words.txt
anomis nuclei --url https://example.com
anomis finding add --title "reflected xss" --severity medium
anomis ledger list
anomis engage close
```

The engagement is the discipline: with none open, `probe` and `scan-secrets`
refuse and every request-bearing command is refused, not dialed. `--allow-private`
exists so a lab box or loopback target can be authorized explicitly, host by
host. `--outscope` always wins. The engagement record is persisted by the
recon package itself, so a fresh process inherits the same authorization.

An object created with `init` gathers the run under one directory: the ledger,
the findings and the receipt trail land inside it, `engage show` names it, and
`engage resume <directory>` reopens the engagement it recorded after a close or
a restart. `engage list` shows what exists.

## The CLI shape

Flags are generated from each tool's own schema, one flag per property, so the
CLI and the tool schemas never drift. Modes can be given as the first word
(`anomis finding list`) or as `--mode list`. Arrays repeat
(`--ports 443 --ports 8443`), object-ish arguments take JSON or plain text
(`probe --body '{"user":"x"}'`).

`anomis help` lists every command with its one-liner; `anomis probe --help`
prints the tool's own description and full flag list.

## Environment

| Variable | Meaning |
| --- | --- |
| `ANOMIS_HOME` | data directory root (engagement record, findings, ledger, receipts, sessions) |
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

## License

PolyForm Noncommercial License 1.0.0 — see [LICENSE](LICENSE).
