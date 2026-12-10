# Changelog

## 1.0.1 — 2026-12-10

Review pass. Runtime behaviour is unchanged. The version is not bumped. This file keeps only the latest entry.

### Changed

- `README.md`: the Validation record now gives the correct total (15 files, 5,236 lines) and lists the checks run in this pass. It also states what was not verified. The earlier review-history notes and superseded figures were removed.
- `.env.example`: the comment no longer says the template cannot drift from `main.go`. The defaults are a manual copy, so the comment now asks that both be updated together.
- `CHANGELOG.md`: rewritten to cover this pass only.

### Review findings

- All 15 project files were read in full.
- No dead or redundant code. Each of the 61 functions, types and variables and each of the 62 constants is referenced outside its own declaration.
- No functional defect was confirmed in `main.go`, `main_test.go`, `entrypoint.sh`, `Dockerfile`, `docker-compose.yml`, `dnscrypt-proxy.toml` or the keep-alive workflow.
- The three DNS stamps in `dnscrypt-proxy.toml` decode to the hostnames and IPv4 addresses listed in the README.
- `entrypoint.sh` supervision was run with stub binaries under dash. SIGTERM exits 0 with no orphaned children. If either service stops, the supervisor exits 1 with the matching message and stops the other service.

### Open item (not changed)

- The gateway rejects a response when a compression pointer targets a name whose own labels end in another pointer. An earlier dnspython check rejected 307 of 316 valid responses. That pass attributed the rejections to this rule but did not separate it from the offset-state checks. The rule is a deliberate policy in `main.go`, so it was left as it is. Whether real upstream answers reach the gateway in this form depends on how dnscrypt-proxy re-encodes them, which is unverified. Test live dnscrypt-proxy output before changing or keeping the rule.

### Not changed

- No Go code was changed. The sandbox had no Go toolchain or network access. The image build runs `go test` and `go vet`, so an uncompiled edit could break the build.
- Candidates considered and not applied: removing the `tar` package from the build stage (unverified against the Alpine base image), pooling the response offset map in `parseDNSMessage` (a small gain that needs benchmarking), and container hardening such as `read_only`, `cap_drop` and `no-new-privileges` (changes runtime behaviour and needs a container run).

### Not verified

- Go 1.27.5 build and tests, `go vet`, the Docker image build (including the certificate step), Docker Compose runtime, GitHub Actions schema validation, ShellCheck, Hadolint, Staticcheck, Actionlint, the real `dnscrypt-proxy -check` step, live upstream queries, the Go and dnscrypt-proxy archive checksums, and the pinned action commit.
