# Changelog

## 1.0.2 — 2026-12-21

### Changed

- **`main.go`, `readDNSQuery`:** the encoded-length ceiling is now computed only on the GET path, where it is used. POST requests no longer compute an unused value. Behaviour is unchanged.
- **`README.md`:** removed the benchmark timings and the checksum "recomputed" claim. The review environment had no Go toolchain and no network access, so those could not have been verified and contradicted the "Not verified" section. The validation record now describes this pass accurately.
- **`README.md`:** removed "latest release checked" and "latest patch release checked" wording for dnscrypt-proxy and Alpine, which were not verified in this environment. The pinned versions are unchanged.
- **`CHANGELOG.md`:** keeps only the latest release entry.

### Verified

- No top-level identifier in `main.go` is unused, apart from the `ServeHTTP` method, which is reached through the `http.Handler` interface.
- Every test helper is used, apart from `SetReadDeadline` and `RoundTrip`, which are interface methods.
- The three DNS stamps in `dnscrypt-proxy.toml` decode to the hostnames and IPv4 addresses in the README upstream table.
- The `entrypoint.sh` child-process check reports live processes as running and zombie, empty, and missing PIDs as stopped, under `dash`.

### Not verified

This release was not compiled or tested here, because the environment had no Go toolchain, Docker, `shellcheck` or network access. Before release, run `go test -count=1 ./...`, `go vet ./...` and `docker compose up --build`. The image build also depends on the pinned dnscrypt-proxy source archive containing a `vendor/` directory, and the pinned checksums have not been re-checked.
