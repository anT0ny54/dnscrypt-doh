# Changelog

## 1.0.3 — 2026-12-28

### Changed

- **`README.md`:** version set to 1.0.3. The validation record now describes this review and replaces the earlier one, which referred to review files that are not part of this repository.
- **`CHANGELOG.md`:** lists only the latest release, as requested.

### Reviewed, no code changes

- All 15 regular project files were read in full. The application code, tests, Dockerfile, Compose file, entrypoint, keep-alive workflow and configuration were checked against each other and against the README.
- No unused top-level declarations or redundant tests were found, and no confirmed bugs or documentation/code conflicts. The DNS stamps in `dnscrypt-proxy.toml` match the upstream table.
- Source, tests, build files and runtime configuration are unchanged. Without a Go toolchain or Docker, a fix could not be verified, so none was applied.

### Not verified

- Go tests, `go vet`, the race detector, fuzzing, benchmarks and the image build were not run.
- The Dockerfile's `-mod=vendor` build step requires a `vendor/` directory in the dnscrypt-proxy 2.1.22 archive. This was not checked.
- The dnscrypt-proxy and Go archive checksums were not recomputed.
