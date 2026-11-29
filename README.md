# dnscrypt-proxy 2 + DoH gateway for SnapDeploy

A compact public DNS-over-HTTPS service for SnapDeploy's Small container (512 MB, 0.25 vCPU). A Go gateway validates DoH traffic and forwards it to a loopback dnscrypt-proxy, which forwards to three pinned HaGeZi resolvers.

## Upstreams

| Name | DoH endpoint | IPv4 in stamp |
|---|---|---:|
| HaGeZiDNS1 | `https://root.hagezi.org/dns-query` | 188.34.161.210 |
| HaGeZiDNS2 | `https://wurzn.hagezi.org/dns-query` | 159.69.155.94 |
| HaGeZiDNS3 | `https://juuri.hagezi.org/dns-query` | 95.217.163.17 |

`dnscrypt-proxy.toml` pins these resolvers with DNS stamps and defines no `[sources]` table, so the remote public-resolver list is never fetched.

The image pins dnscrypt-proxy 2.1.20 and verifies its source archive with SHA-256. The latest upstream release at this review, 2.1.21 (published 2026-11-22), changes how forwarded replies with mismatched DNS questions are handled: they are rejected instead of falling back to regular resolvers. The GitHub release page marks the 2.1.21 tag signature as verified. The gateway also validates the final response's ID, opcode and question before returning it, but that downstream check does not replace the proxy's internal resolver-selection and fallback behavior. The configuration sets its own `netprobe_address` and `bootstrap_resolvers`, so the 2.1.21 default changes are separate from this hardening. Version 2.1.21 is a candidate update, but the image remains pinned to 2.1.20 until a SHA-256 is independently computed for the exact generated source archive and a Docker build plus `dnscrypt-proxy -check` validate the resulting binary and runtime configuration. GitHub does not publish a digest for its generated source archives; no unverified candidate digest is recorded or used in the Dockerfile. Keep the version and independently computed archive checksum paired and update both together. See the [2.1.21 release notes](https://github.com/DNSCrypt/dnscrypt-proxy/releases/tag/2.1.21).

## Request flow

```text
Client
  | HTTPS
  v
SnapDeploy managed edge (TLS)
  | HTTP :$PORT
  v
Go DoH gateway
  - per-client fixed-window rate limit (IPv4 address or IPv6 /64)
  - global concurrency ceiling
  - bounded request and response validation
  | HTTPS 127.0.0.1:8053 (self-signed localhost certificate)
  v
dnscrypt-proxy 2.1.20
  - small in-memory cache
  - p2 load balancing
  - 3 pinned HaGeZi DoH upstreams
```

SnapDeploy supplies the public certificate and routes HTTP to the container port, so the gateway serves plain HTTP on all interfaces and relies on the edge for TLS. Only the gateway-to-dnscrypt-proxy hop is loopback, and it uses a certificate generated at image build time. `PORT` comes from the environment.

## Process supervision

The container runs [tini](https://github.com/krallin/tini) as PID 1 for signal forwarding and reaping. `entrypoint.sh` is the direct parent of both services:

1. Validates the dnscrypt-proxy configuration with `-check`.
2. Starts dnscrypt-proxy, which logs to stderr (no `log_file`, so the unprivileged user never reopens `/dev/stdout`), then starts the gateway.
3. Every 500 ms checks each child's Linux process state through `/proc`, and exits with status 1 if either service stops. The check treats zombies as stopped, and it validates PIDs as numeric before reading them. It does not use `kill -0` (which reports zombies as alive) or BusyBox `wait -n` (which can miss an already-exited older child).
4. On `SIGTERM`, `SIGINT` or `SIGHUP`, stops the gateway first so in-flight requests drain for up to 5 seconds, then stops dnscrypt-proxy. Further stop signals are ignored until both have stopped, so a repeated signal cannot cut the drain short or orphan dnscrypt-proxy.

Traps are installed before validation and startup, so a stop signal during startup takes the same cleanup path. The one gap is a signal arriving in the instant between a fork and the shell recording its PID. Tini forwards signals to the entrypoint only, and when the entrypoint exits, the container runtime tears down the PID namespace.

## Configuration

All gateway settings are environment variables. Invalid or out-of-range numeric values fall back to the default. The gateway exits at startup for an invalid `DOH_PATH` or a port it cannot bind.

| Variable | Default | Valid range and notes |
|---|---|---|
| `PORT` | `8080` | 1-65,535. Invalid values fall back to `8080` in both the server and the health check. Compose also uses it for port interpolation, so overrides must be valid. Normally managed by SnapDeploy. |
| `DOH_PATH` | `/dns-query` | Canonical absolute path (see rules below). |
| `RATE_LIMIT` | `99` | 1-1,000,000 requests per window per client. |
| `RATE_WINDOW_SECONDS` | `60` | 1-86,400. |
| `MAX_DNS_MESSAGE_BYTES` | `8192` | 512-65,535. |
| `MAX_CONCURRENCY` | `16` | 1-16, the hard ceiling for the 0.25 vCPU tier. |
| `MAX_CLIENT_IPS` | `8192` | 64-32,768 tracked clients. |
| `TRUST_PROXY_HEADERS` | `false` in the gateway, `true` in the image | `1/true/yes/on` or `0/false/no/off`. Compose defaults to `false`; see Proxy-header trust. |
| `GOMAXPROCS`, `GOMEMLIMIT` | Go defaults | Set to `1` and `160MiB` in the image. Each applies to each Go process separately. |

The image sets only `PORT`, `TRUST_PROXY_HEADERS`, `GOMAXPROCS` and `GOMEMLIMIT`. Every other value comes from the defaults in `main.go`, so the table cannot drift from the code.

### `DOH_PATH` rules

The gateway rejects a path that:

- does not start with `/`;
- is `/` or `/health`, which are reserved;
- contains `?`, `#` or `%`, which would make the decoded path ambiguous with its escaped spelling;
- has repeated slashes or dot segments.

One trailing slash is allowed. The upstream URL `https://127.0.0.1:8053/dns-query` is fixed in `main.go` and `dnscrypt-proxy.toml`; `DOH_PATH` changes only the public path.

## Rate limiting and backpressure

Each client gets 99 `/dns-query` requests per fixed 60-second window by default. A client is an IPv4 address or the /64 prefix of an IPv6 address, so one IPv6 subscriber cannot multiply its quota by rotating addresses. IPv4-mapped IPv6 addresses are normalized to IPv4 before keying. Malformed requests on supported methods still consume quota. `/health` and `/` are not rate-limited.

The limiter has 64 shards with lazily allocated maps and one global atomic entry cap. A shard map is allocated only after a new client reserves a global slot, so a full table never creates empty maps, and a shard filling early never rejects a client while the table has room. Cleanup runs every `min(window, 30 s)`, reclaims expired entries, and releases a shard map once it empties.

Time comes from a forward-only logical clock: wall time plus monotonic elapsed time, with an atomic maximum that clamps late samples from concurrent shards. A backwards wall-clock correction cannot reopen an exhausted window, and `Retry-After` countdowns keep moving.

- An over-quota client gets 429 with `Retry-After` set to the whole seconds left in the current window.
- A new client when the table is full gets 503 with `Retry-After: 1`. It is never misreported as rate-limited.

A global semaphore caps concurrent DoH requests at 16. It is acquired before any body reading or base64 decoding, so a flood cannot consume CPU or memory. When it is full, new requests get 503 with `Retry-After: 1`, and the slot is released on every response path.

Handlers set a 2-second read deadline, on a best-effort basis through `http.ResponseController`, whenever a request body will be left unread. This covers unsupported methods, unknown paths, and requests rejected by concurrency or admission, so net/http's post-handler cleanup does not wait for the server's longer read timeout. An admitted DoH request starts the same 2-second deadline just before parsing; POST bodies therefore have a 2-second read budget even though `http.Server.ReadTimeout` is 7 seconds. Starting it after admission means time spent waiting for admission does not shorten that budget. The deadline is cleared as soon as a POST body reaches EOF, even if DNS validation then rejects it. It must be cleared then, because net/http's background read would otherwise hit it while the request waits for the upstream and cancel valid slow lookups. Rejections that leave bytes unread keep the short deadline. The upstream wait has its own 6-second context.

## Endpoints

### `GET /health`

Returns `200` with `{"service":"minimal-hagezi-doh","status":"ok","uptime":"..."}` once the gateway completes a real TLS handshake with the local dnscrypt-proxy listener. Otherwise it returns `503` with `"status":"starting"`. The dial and handshake share one 500 ms deadline, and the result is cached for 2 seconds. A check that arrives during a running probe gets the last cached result rather than waiting. A real handshake is needed because a bare TCP open and close is logged by Go's HTTP server as a spurious TLS EOF. `GET` and `HEAD` are supported; other methods get 405 with `Allow: GET, HEAD`.

### `GET /`

Returns `{"endpoint":"<DOH_PATH>","rateLimit":"<RATE_LIMIT> requests/<RATE_WINDOW_SECONDS>s per client (IPv4 address or IPv6 /64)","service":"minimal-hagezi-doh"}`. The rate-limit text names the same client identity the limiter uses. `GET` and `HEAD` only.

Both JSON responses are encoded from fixed-field structs, so polling allocates no maps.

### Unknown paths

Any other path gets a JSON 404. Paths are dispatched directly rather than through `http.ServeMux`, so dot segments and repeated slashes are never silently redirected. Alternate percent-encoded spellings of a registered path, such as `/%68ealth` or `/dns%2Dquery`, get 404 rather than being decoded into a match. Canonical escaping of characters that need it still works.

### DoH requests

`GET` and `POST` are supported on `DOH_PATH`. Other methods get 405 with `Allow: GET, POST`.

- **POST** requires `Content-Type: application/dns-message` and a body no larger than `MAX_DNS_MESSAGE_BYTES`. The body is read through a size-bounded helper that pre-sizes its buffer from `Content-Length`.
- **GET** requires exactly one `dns` parameter holding raw URL-safe base64 without padding. Non-canonical spellings are rejected: the final character's unused padding bits must be zero. Duplicate `dns` parameters, malformed query strings and CR or LF inside the value are rejected.
- **GET size limit.** Two ceilings apply. The absolute cap is 12,288 encoded characters, which decodes to at most 9,216 bytes, so any message larger than 9,216 bytes can only be sent by POST. The configured ceiling is `EncodedLen(MAX_DNS_MESSAGE_BYTES)`; with the default of 8,192 that is 10,923 characters (the binding limit). A single-parameter query longer than the absolute cap is rejected with 414 before parsing. Only `&` counts as a separator tolerated in that check, because `url.ParseQuery` rejects `;`. Extra parameters are allowed, bounded by `MaxHeaderBytes`.
- **Message validation** runs before anything is forwarded. A query must contain exactly one uncompressed question, no answer or authority records, and at most one root-owned EDNS OPT record in Additional ([RFC 6891](https://www.rfc-editor.org/rfc/rfc6891)). TSIG and SIG(0) signed queries are rejected, because the gateway does not authenticate signatures. The parser checks EDNS option framing, rejects trailing bytes, enforces the 255-byte name limit and caps records at 4,096. Name compression is single-hop: a pointer must target an earlier non-root label sequence that ends before the pointer, nested pointers are rejected, and label payload bytes are opaque ([RFC 9267 Section 2](https://www.rfc-editor.org/rfc/rfc9267.html#section-2)).
- **Upstream responses** must match the query's ID, opcode and question. Question names compare case-insensitively; QTYPE and QCLASS compare exactly. Responses may carry TSIG or SIG(0), but the gateway only checks that they sit in the final Additional position ([RFC 8945](https://www.rfc-editor.org/rfc/rfc8945), [RFC 2931](https://www.rfc-editor.org/rfc/rfc2931)). It does not verify their signatures. Duplicate or misplaced OPT records and malformed EDNS options are rejected.
- **Upstream status and redirects.** The gateway requires exactly HTTP 200 from its fixed local upstream. This is stricter than [RFC 8484 Section 4.2.1](https://www.rfc-editor.org/rfc/rfc8484#section-4.2.1), which allows any 2xx. Redirects are not followed. Non-200 status, wrong content type and oversized responses return 502.
- **Timeouts.** The 6-second upstream deadline covers response headers, successful body reads and the bounded drain of an error body. A deadline expiry returns 504, and any other upstream failure returns 502.
- **Bounded reads.** A known-oversized upstream body is rejected without being read. Unknown-length bodies are read only up to the limit plus one byte. A connection that cannot be drained within that bound is discarded.
- Successful responses carry `Cache-Control: no-store`. dnscrypt-proxy keeps its own bounded cache.

## Proxy-header trust

The gateway binary defaults to `TRUST_PROXY_HEADERS=false`. The image sets it to `true` for SnapDeploy, whose managed edge overwrites `CF-Connecting-IP` and `X-Forwarded-For`. Compose defaults to `false` because it publishes the container port directly. Set `true` there only when a trusted edge overwrites those headers. If the port is reachable with no such edge, keep `false`, because spoofed headers would let clients bypass per-client limits. IPv6 zone identifiers are stripped before limiting in either mode.

## Performance notes

- The image sets `GOMAXPROCS=1` and `GOMEMLIMIT=160MiB`. These apply separately to the gateway and to dnscrypt-proxy.
- dnscrypt-proxy cache: 16,384 entries. Local client ceiling: 16. Client-identity ceiling: 8,192. Gateway concurrency: 16. Default DNS message size: 8,192 bytes.
- Common GET queries (`dns=` followed only by base64url characters) skip `url.ParseQuery` and avoid its values-map allocation. On Go 1.23.2 in this review sandbox, `BenchmarkReadDNSQueryGET` measured 83.58–84.42 ns/op, 32 B/op and one allocation per operation across three runs. This local microbenchmark is not a throughput claim. Any other shape, including percent-encoded or multi-parameter queries, uses the parser fallback. `TestPlainDNSParamMatchesParseQuery` checks the fast path against `url.ParseQuery`.
- Header blocks are capped at 16 KiB for inbound requests, the loopback upstream response and the health-check response. The upstream transport caps connections at the concurrency limit, and the response body has its own size bound.
- Timeouts: 2 seconds for request headers, a 7-second server-level read timeout, a tighter 2-second handler-managed body-read deadline, a 6-second upstream context, and a 13-second response-write deadline (the conservative 7-second read window plus 6 seconds upstream). The handler-managed deadline is the effective body-read budget after admission.
- The gateway binds its socket before announcing startup, validates the path before serving, drains for up to 5 seconds on shutdown, and never follows upstream redirects.

## Build, test and run

The module declares `go 1.27`. The Dockerfile pins Go 1.27.4, and the image build runs `go test ./...` and `go vet ./...` before producing binaries, so a failing test or vet error stops the build.

```bash
go test -count=1 ./...
go test -race -count=1 ./...
go test -cover -count=1 ./...
go vet ./...
go test -run='^$' -bench=BenchmarkReadDNSQueryGET -benchmem ./...
go test -fuzz=FuzzParseDNSMessage -fuzztime=30s ./...
docker compose up --build
```

`-count=1` disables Go's test cache. The fuzz target is a bounded extra check on the DNS parser.

Compose reads `.env` if present (this needs Docker Compose 2.24 or newer):

```bash
cp .env.example .env
```

The template activates only `PORT` and `TRUST_PROXY_HEADERS`. Every other setting is commented out at its built-in default, so uncomment a line only to change it. Compose passes its resolved `PORT` into the container and uses the same value for the host and container port mapping, including when a shell variable overrides `.env`.

Real settings belong in `.env` or a variant such as `.env.local`, `.env.production` or `production.env`. The `*.env*` pattern makes Git ignore these at any depth, with `/.env.example` as the only exception. The build context excludes the same files through `**/*.env*`, along with documentation, Compose and workflow files, ZIP archives and `keep-alive.txt`. Only `go.mod`, `main.go`, `main_test.go`, `dnscrypt-proxy.toml`, `entrypoint.sh` and the Dockerfile reach the builder.

The Dockerfile checksum-verifies the pinned Go and dnscrypt-proxy archives, then runs tests and `go vet` and builds both binaries. File modes and ownership are set with `COPY --chmod` and `--chown`, not a separate `RUN chmod` that would duplicate the binaries in a layer. The runtime image installs only `ca-certificates` and `tini`, runs as the unprivileged `doh` user, exposes port 8080, and defines a `HEALTHCHECK` that runs `doh-gateway -healthcheck` every 15 seconds. That mode requests `/health` on the port the gateway binds, using the same validation and fallback, and it requires the service identity and `status: "ok"` in a bounded JSON body. An unrelated local service returning 200 therefore cannot pass.

## Testing

`main_test.go` covers:

- **DNS wire format:** question shape, label bytes, the 255-byte name boundary, single-hop compression, the record ceiling, EDNS framing and placement, TSIG and SIG(0) placement and rejection, and nested or overlapping pointers.
- **GET and POST input:** base64url canonicality, line breaks, duplicate or malformed parameters, the fast-path equivalence with `url.ParseQuery`, the 414 fast-fail, content-type and body-size checks, streaming limits, and read-deadline behaviour.
- **Rate limiting:** IPv6 /64 grouping, IPv4-mapped normalization, lazy shards, global capacity, concurrent quota enforcement, clock-step handling, `Retry-After` values, cleanup, and release of empty shard maps.
- **Body reading:** the exact-hint single-allocation guarantee, `limit+1` bounds for reads and error-body drains, no-progress handling for stalled readers, and a randomized chunked-read check with a fixed seed.
- **Routing and identity:** path validation, dispatch without redirects, encoded-path aliases, JSON responses, allowed methods, and the root endpoint's rate-limit text.
- **Upstream and health:** ID, opcode and question matching, status and content-type checks, redirect refusal, size bounds, 504 versus 502 mapping, health-probe caching and deadline, and `-healthcheck` exit codes and port handling.

## Validation record (2026-11-30)

The module targets Go 1.27 and the Dockerfile pins Go 1.27.4. The only Go toolchain available in this pass was Go 1.23.2, so Go validation used a scratch copy with only its `go.mod` directive lowered to `go 1.23`; the repository's `go.mod` remains `go 1.27` and the production source and tests were unchanged.

- `gofmt -l`, `go test -count=1`, `go vet`, `go test -race -count=1`, `go test -cover -count=1`, native amd64 `go build`, and Linux arm64 cross-build pass. Statement coverage is 87.4%.
- `sh -n entrypoint.sh` and `busybox sh -n entrypoint.sh` pass. The Compose and GitHub Actions YAML files parse, and `dnscrypt-proxy.toml` parses with the expected empty public listener list and loopback DoH listener.
- `FuzzParseDNSMessage` completed a 5-second, single-worker smoke run (52,278 executions) without a failure. This is not an exhaustive fuzz campaign.
- `BenchmarkReadDNSQueryGET` measured 83.58–84.42 ns/op, 32 B/op and one allocation per operation across three runs on this sandbox. This microbenchmark is not a throughput claim.

Not run: Go 1.27.4 validation, the Docker image build, ShellCheck, the real dnscrypt-proxy `-check` step, or live HaGeZi upstream queries. Docker and ShellCheck were unavailable in this environment.
## Repository keep-alive

`.github/workflows/Keep-Alive.yml` runs daily at 03:17 UTC and on manual dispatch, with only `contents: write`. It pins `actions/checkout` to the immutable release commit `3d3c42e5aac5ba805825da76410c181273ba90b1` (v7.0.1) and keeps `persist-credentials: true`, which the later authenticated fetch and push need. Each attempt fetches the branch tip, rewrites `keep-alive.txt` with a UTC timestamp, and commits with `[skip ci]`. A rejected push triggers a fresh fetch and rebuild, for up to three attempts in total. Rebuilding the commit avoids rebase conflicts when another commit touches the same file. Branch protection that requires pull requests or signed commits, or that blocks the Actions token from pushing, must be configured to allow this workflow, or the workflow must change to a pull-request flow. Manual dispatch must target a branch, not a tag. `keep-alive.txt` is tracked and excluded from the Docker build context.

## Changelog

See [`CHANGELOG.md`](CHANGELOG.md).

## 🔗 Related projects (not part of this repository)

The services below are maintained separately and are **not** part of this repository, its build pipeline, or its release cycle. They are listed here for convenience only.

### 🌐 Free DNS Services

High-performance DNS utilizing HaGeZi Blocklists (Multi Pro + TIF).

| Blocklist | DNS-over-HTTPS (DoH) |
| :--- | :--- |
| Multi Pro + TIF | `https://freedns.koyeb.app/dns-query` (Recommended) |
| Multi Pro + TIF | `https://dns.mydoh.workers.dev/dns-query` (Recommended) |
| Multi Pro + TIF | `https://dns-pi.vercel.app/api/doh/dns-query` (Recommended) |
| Multi Pro + TIF | `https://dnssix.netlify.app/api/doh/dns-query` |
| Multi Pro + TIF | `https://dns-93aca.containers.snapdeploy.app/dns-query` |
| Multi Pro + TIF | `https://doh-93aca.containers.snapdeploy.app/dns-query` |

### ⚡ Bandwidth Hero Server

A lightweight image optimization proxy designed to slash bandwidth usage and accelerate web browsing.

Bandwidth Hero Server fetches remote images, compresses them on the fly, and delivers optimized versions to the client. This significantly reduces data consumption while improving page load performance.

🖥️ **Live Demo:** [Bandwidth Hero](https://bhserv.netlify.app/).

## Supporting the Project

If you find this project useful, donations are appreciated:

- **Bitcoin**: `1HntwKxyqGCfnSGvGLMUTRAqLnTvLarAQP`

## License

See [`LICENSE`](LICENSE).
