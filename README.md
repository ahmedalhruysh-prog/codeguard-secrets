# CodeGuard Secrets

CodeGuard is a standalone Go scanner for source files and CI streams. It uses
only the Go standard library and performs no network lookups. The initial
release scans one input per invocation.

## Quick start

Use Go 1.26 and Make. Race tests also require a supported platform with cgo
and a C compiler.

```sh
make build
bin/codeguard version
bin/codeguard scan go.mod
printf '%s\n' 'password=synthetic-example' | bin/codeguard scan -
```

The last command intentionally exits with status 1 and emits this JSON object.

```json
{"version":"1","findings":[{"rule":"credential-assignment","line":1}]}
```

Use `codeguard scan [FILE|-]`. Omitting the file reads standard input.
Use `help` for usage. Run the compiled binary in CI to preserve exit codes.

| Exit | Meaning |
| --- | --- |
| 0 | Successful scan with no findings, or successful help/version |
| 1 | Scan completed with findings |
| 2 | Invalid invocation, input error, scan limit, or report write failure |

Consume stdout only for completed scans. Diagnostics go to stderr. The
[v1 schema](schema/report-v1.json) permits only a version, static rule IDs
and one-based line numbers. Keep file associations in the caller. Never pass
credentials as arguments or enable shell tracing around sensitive input.

## Scope and design

- `cmd/codeguard` handles input, JSON encoding and exit status. It discards
  underlying error details because they may contain paths or input.
- `scan.Engine` accepts an io.Reader. The Lines implementation borrows a
  reusable line buffer and emits one finding per matching rule per line in
  registration order. It rejects lines over 1 MiB and scans exceeding 10,000
  findings before writing any report. Memory scales with the longest line
  and number of findings within those bounds.
- `detectors.Assignment` uses a precompiled Go regular expression for common
  password, secret, client secret, API key and access token assignments.
  It requires at least eight consecutive supported value characters.
  This heuristic can flag examples and miss short, multiline, encoded or
  provider-specific credentials. A clean scan cannot prove absence of secrets.
- To extend detection, implement scan.Detector with a constant ID and a
  stateless Match method. Never log or retain input. Register the rule in
  the CLI, add positive and negative tests, and update the schema version
  when changing the accepted report contract.

Directory traversal, Git history and credential verification are outside
this release. Supply trusted file paths or pipe content through stdin.

## Development and containers

```sh
make lint                 # go vet and gofmt
make test                 # race-enabled unit tests
go test -bench=. -benchmem ./detectors
make docker               # build and smoke-test the image
docker run --rm -i --network none --read-only --cap-drop ALL codeguard:local scan - < go.mod
```

The Docker build uses a digest-pinned Go builder and copies a static binary
into a scratch image running as UID/GID 65532. Refresh the builder digest
when upgrading Go. GitHub Actions runs the build, lint, test and container
checks on pushes and pull requests without publishing images.
