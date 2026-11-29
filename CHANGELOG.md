# Changelog

This project does not use semantic versioning. Pinned component versions are
recorded in the Dockerfile. Only the latest modification log is retained.

## Latest modification — 2026-11-30

### Changed

- `README.md`: refreshed the reproducible fuzz and GET benchmark measurements
  from this review pass.
- `CHANGELOG.md`: replaced the previous entry with this latest review log.

### Review scope and findings

- Rechecked DNS wire parsing and compression bounds, EDNS framing and record
  placement, query decoding and size limits, POST body deadlines, bounded body
  reads and error drains, upstream response matching, rate-limit concurrency
  and cleanup, logical-clock behavior, client identity parsing, health probing,
  shutdown supervision, and deployment/configuration integration. No
  additional dead or redundant production code, confirmed defects,
  configuration conflicts or safe source optimizations were found. The
  existing bounded upstream error-body drain and its regression tests remain
  unchanged. No Go source, test or deployment file needed modification in
  this pass.
- Rechecked current upstream component information against official sources:
  dnscrypt-proxy 2.1.21 is the latest release listed and its GitHub tag is
  marked verified; the Go 1.27.4 Linux amd64 and arm64 archive checksums in the
  Dockerfile match go.dev; Alpine 3.24.4 is the current stable release listed
  by Alpine. The project pins and repository deployment settings remain
  unchanged. The Docker image remains pinned to dnscrypt-proxy 2.1.20 because
  the generated 2.1.21 source archive checksum has not been independently
  established here and this environment cannot run a Docker build or the real
  `dnscrypt-proxy -check` step.

### Validation

- Available toolchain: Go 1.23.2. On a scratch copy with only the `go.mod`
  directive lowered from `1.27` to `1.23`, `gofmt`, unit tests, `go vet`, race
  detection, coverage, native amd64 build and Linux arm64 cross-build pass.
  Statement coverage is 87.4%. The repository's `go.mod` remains `go 1.27`.
- POSIX `sh -n` and BusyBox `sh -n` pass. The Compose and GitHub Actions YAML
  files parse, and `dnscrypt-proxy.toml` parses with the expected empty public
  listener list and loopback DoH listener. The fixed loopback host, port and
  `/dns-query` path also match between `main.go` and `dnscrypt-proxy.toml`.
- `FuzzParseDNSMessage` completed a 5-second, single-worker smoke run with
  52,278 executions and no failure. This is not an exhaustive fuzz campaign.
- `BenchmarkReadDNSQueryGET` measured 83.58–84.42 ns/op, 32 B/op and one
  allocation per operation across three runs. This local microbenchmark is
  not a throughput claim.

### Environment limitations

- Go 1.27.4 could not be run directly; only the scratch validation copy used
  Go 1.23.2.
- Docker, ShellCheck and the `dnscrypt-proxy` binary were unavailable. The
  Docker image build, real `dnscrypt-proxy -check`, live HaGeZi queries and
  deployed end-to-end behavior were not tested.
