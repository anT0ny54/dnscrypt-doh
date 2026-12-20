package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	defaultPort            = 8080
	defaultDoHPath         = "/dns-query"
	fixedUpstreamHost      = "127.0.0.1:8053"
	fixedUpstreamURL       = "https://" + fixedUpstreamHost + "/dns-query"
	defaultRateLimit       = 99
	defaultRateWindowSec   = 60
	defaultMaxBodyBytes    = 8192
	defaultConcurrency     = 16
	defaultClientEntries   = 8192
	defaultMaxHeaderBytes  = 16 << 10
	defaultMaxGetQuerySize = 12 << 10
	// maxGetQueryFastFail is the raw-query length above which a separator-less
	// GET query is rejected with 414 before parsing. "&" is the only separator
	// tolerated here: url.ParseQuery rejects query settings containing ";",
	// so a semicolon must not let an oversized query bypass the fast-fail.
	maxGetQueryFastFail     = defaultMaxGetQuerySize + len("dns=")
	minMaxBodyBytes         = 512
	maxMaxBodyBytes         = 65535
	maxRateLimit            = 1000000
	maxRateWindowSec        = 86400
	maxConcurrency          = 16
	maxClientEntries        = 32768
	maxDNSNameBytes         = 255
	maxDNSRecords           = 4096
	dnsTypeNS               = 2
	dnsTypeMD               = 3
	dnsTypeMF               = 4
	dnsTypeCNAME            = 5
	dnsTypeSOA              = 6
	dnsTypeMB               = 7
	dnsTypeMG               = 8
	dnsTypeMR               = 9
	dnsTypePTR              = 12
	dnsTypeMINFO            = 14
	dnsTypeMX               = 15
	dnsTypeRP               = 17
	dnsTypeAFSDB            = 18
	dnsTypeRT               = 21
	dnsTypeSIG              = 24
	dnsTypeNXT              = 30
	dnsTypeSRV              = 33
	dnsTypeNAPTR            = 35
	dnsTypePX               = 26
	dnsTypeKX               = 36
	dnsTypeOPT              = 41
	dnsTypeTSIG             = 250
	dnsOpcodeMask           = 0x7800
	shardCount              = 64
	dnsOffsetBlocked        = 1
	dnsOffsetNameBoundary   = 2
	dnsOffsetNameData       = 3
	upstreamTimeout         = 6 * time.Second
	requestReadTimeout      = 7 * time.Second
	bodyReadTimeout         = 2 * time.Second
	responseWriteTimeout    = requestReadTimeout + upstreamTimeout
	upstreamProbeTimeout    = 500 * time.Millisecond
	upstreamProbeCacheTTL   = 2 * time.Second
	maxHealthcheckBodyBytes = 4096
	maxReadNoProgress       = 100
	shutdownGrace           = 5 * time.Second
	maxCleanupIntervalSec   = 30
	// offsetStackBytes sizes the stack-resident compression-offset map for
	// responses up to 4 x offsetStackBytes bytes. Larger responses fall back to
	// a heap allocation, so this only affects allocation count, not behaviour.
	offsetStackBytes = 256
)

// serviceName is reported by the / and /health endpoints.
const serviceName = "minimal-hagezi-doh"

// dnsMessageMediaType is the only media type this gateway accepts or sends for
// DNS wire messages (RFC 8484 Section 6).
const dnsMessageMediaType = "application/dns-message"

type rateEntry struct {
	window uint64
	count  uint32
}

type rateLimitResult uint8

const (
	rateAllowed rateLimitResult = iota
	rateExceeded
	rateCapacityReached
	rateInvalidAddress
)

type rateShard struct {
	mu sync.Mutex
	m  map[netip.Addr]rateEntry
}

type rateLimiter struct {
	shards     [shardCount]rateShard
	limit      uint32
	windowSec  uint64
	maxEntries int64
	entries    atomic.Int64
	// clockStart carries Go's monotonic clock reading. clockOffset stores the
	// greatest observed wall-Unix-nanoseconds minus elapsed monotonic nanoseconds.
	// clockMax stores the greatest projected logical timestamp, so a caller
	// delayed after sampling time.Now cannot publish an older clock value after
	// another shard has already observed a newer one.
	clockStart  time.Time
	clockOffset atomic.Int64
	clockMax    atomic.Int64
}

func newRateLimiter(limit, windowSec, maxEntries int) *rateLimiter {
	if limit < 1 || limit > maxRateLimit {
		limit = defaultRateLimit
	}
	if windowSec < 1 || windowSec > maxRateWindowSec {
		windowSec = defaultRateWindowSec
	}
	if maxEntries < shardCount || maxEntries > maxClientEntries {
		maxEntries = defaultClientEntries
	}
	// Shard maps are allocated lazily. A large MAX_CLIENT_IPS value should not
	// reserve map buckets for every shard before the first client arrives.
	started := time.Now()
	startUnixNano := started.UnixNano()
	if startUnixNano < 0 {
		startUnixNano = 0
	}
	r := &rateLimiter{
		limit:      uint32(limit),
		windowSec:  uint64(windowSec),
		maxEntries: int64(maxEntries),
		clockStart: started,
	}
	r.clockOffset.Store(startUnixNano)
	r.clockMax.Store(startUnixNano)
	return r
}

// logicalUnixSeconds combines wall time with the process-local monotonic clock.
// The offset only moves forward, so a backwards wall-clock correction cannot
// reset quotas. Elapsed monotonic time keeps the clock advancing while the
// wall clock is behind, so Retry-After countdowns continue to run.
func (r *rateLimiter) logicalUnixSeconds() uint64 {
	now := time.Now()
	return r.logicalUnixSecondsAt(now.UnixNano(), now.Sub(r.clockStart).Nanoseconds())
}

// logicalUnixSecondsAt updates the forward-only wall/monotonic offset and
// returns its non-decreasing projection at elapsedNano. The atomic maximum
// also handles samples that reach this function out of order across shards.
// Keeping this arithmetic separate makes clock-step behavior deterministic in
// tests.
func (r *rateLimiter) logicalUnixSecondsAt(wallUnixNano, elapsedNano int64) uint64 {
	if wallUnixNano < 0 {
		wallUnixNano = 0
	}
	if elapsedNano < 0 {
		elapsedNano = 0
	}
	candidateOffset := wallUnixNano - elapsedNano
	for {
		currentOffset := r.clockOffset.Load()
		if candidateOffset <= currentOffset || r.clockOffset.CompareAndSwap(currentOffset, candidateOffset) {
			break
		}
	}
	logicalUnixNano := elapsedNano + r.clockOffset.Load()
	// time.Now is sampled before this helper is entered. Under contention, a
	// goroutine with an older sample can be delayed while another shard
	// publishes a later timestamp. Clamp the projection with an atomic max so
	// that stale samples cannot move quota windows or cleanup time backwards.
	for {
		previous := r.clockMax.Load()
		if logicalUnixNano <= previous {
			logicalUnixNano = previous
			break
		}
		if r.clockMax.CompareAndSwap(previous, logicalUnixNano) {
			break
		}
	}
	if logicalUnixNano <= 0 {
		return 0
	}
	return uint64(logicalUnixNano / int64(time.Second))
}

func addrHash(a netip.Addr) uint64 {
	b := a.As16()
	var x uint64 = 0x9e3779b97f4a7c15
	for i := 0; i < 16; i += 8 {
		v := binary.LittleEndian.Uint64(b[i:])
		x ^= v + 0x9e3779b97f4a7c15 + (x << 6) + (x >> 2)
		x ^= x >> 30
		x *= 0xbf58476d1ce4e5b9
		x ^= x >> 27
	}
	return x ^ (x >> 31)
}

// secondsUntilWindowReset returns the number of whole seconds (1 through
// windowSec) until the next fixed-window boundary. Keeping this tied to the
// same timestamp used for the quota decision avoids telling clients to wait a
// full extra window when only a small part of the current window remains.
// windowSec is always >= 1 because newRateLimiter validates it.
func secondsUntilWindowReset(unixSeconds, windowSec uint64) uint64 {
	return windowSec - unixSeconds%windowSec
}

func (r *rateLimiter) allowWithRetryAfter(ip netip.Addr) (rateLimitResult, uint64) {
	if !ip.IsValid() {
		return rateInvalidAddress, 0
	}
	// Normalize IPv4-mapped IPv6 addresses first; otherwise the /64 grouping
	// below would collapse every mapped IPv4 client into one shared quota.
	// parseClientIP already unmaps, so this protects other callers.
	ip = ip.Unmap()
	// Rate-limit IPv6 clients per /64: a single subscriber normally controls
	// a whole /64, so per-address keys would let one host mint unlimited
	// identities and bypass the per-client quota.
	// ip is valid here, so Prefix(64) cannot fail.
	if ip.Is6() {
		p, _ := ip.Prefix(64)
		ip = p.Addr()
	}
	idx := int(addrHash(ip) % shardCount)
	sh := &r.shards[idx]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	// Read the clock after acquiring the shard lock so contention across a
	// window boundary cannot make this decision use an already-expired window.
	nowUnix := r.logicalUnixSeconds()
	nowWindow := nowUnix / r.windowSec
	// Reading a nil map is defined and reports !ok, so an unallocated shard
	// needs no guard before the lookup.
	entry, ok := sh.m[ip]
	if !ok {
		// The global entry counter is the only capacity guard. A per-shard cap
		// would reject a client whose hash bucket filled early even when other
		// shards still have room.
		if !r.reserveEntry() {
			return rateCapacityReached, 0
		}
		// Do not allocate an otherwise-unused shard map for a client that
		// cannot be tracked because the global table is already full.
		if sh.m == nil {
			sh.m = make(map[netip.Addr]rateEntry)
		}
		entry = rateEntry{window: nowWindow}
	}

	// Only an older logical window resets the count. The logical clock never
	// moves backwards; an unexpectedly future entry is retained defensively.
	if entry.window < nowWindow {
		entry.window = nowWindow
		entry.count = 0
	}
	if entry.count >= r.limit {
		return rateExceeded, secondsUntilWindowReset(nowUnix, r.windowSec)
	}
	entry.count++
	sh.m[ip] = entry
	return rateAllowed, 0
}

func (r *rateLimiter) reserveEntry() bool {
	for {
		current := r.entries.Load()
		if current >= r.maxEntries {
			return false
		}
		if r.entries.CompareAndSwap(current, current+1) {
			return true
		}
	}
}

// cleanupInterval bounds how long expired entries can occupy limiter slots.
// The sweep runs at most every 30 seconds, so an expired entry is reclaimed
// within one sweep rather than up to a full window later (a day at the
// 86,400-second maximum).
func cleanupInterval(windowSec int) time.Duration {
	if windowSec > maxCleanupIntervalSec {
		windowSec = maxCleanupIntervalSec
	}
	return time.Duration(windowSec) * time.Second
}

func (r *rateLimiter) cleanup() {
	// One logical-clock read serves the whole sweep. The forward-only logical
	// clock is shared with request admission, so a backwards wall-clock step
	// during or after this sweep cannot make an expired entry current again.
	nowWindow := r.logicalUnixSeconds() / r.windowSec
	for i := range r.shards {
		sh := &r.shards[i]
		sh.mu.Lock()
		for k, v := range sh.m {
			// Only entries older than the logical current window are expired.
			// Keep equal or future entries rather than risking premature eviction.
			if v.window < nowWindow {
				delete(sh.m, k)
				r.entries.Add(-1)
			}
		}
		// A shard that has become empty no longer needs to retain its map
		// buckets. Future clients will allocate a fresh map under this lock.
		if len(sh.m) == 0 {
			sh.m = nil
		}
		sh.mu.Unlock()
	}
}

// loopbackTLSConfig is shared by the gateway's upstream HTTP transport and
// the health probe. crypto/tls forbids modifying a Config once it is in use,
// but sharing a read-only Config across goroutines is safe and avoids
// re-allocating one for every 2-second probe.
var loopbackTLSConfig = &tls.Config{
	// dnscrypt-proxy's local DoH service uses the localhost self-signed
	// certificate generated at image build time. It is only ever used for the
	// fixed loopback upstream, never for public destinations.
	InsecureSkipVerify: true, //nolint:gosec // loopback-only fixed upstream
	MinVersion:         tls.VersionTLS12,
}

// probeDialer is shared by all upstream health probes. A net.Dialer is safe
// for concurrent use. It has no Timeout of its own: the probe's context
// carries the single deadline for the dial and the TLS handshake together.
var probeDialer net.Dialer

type server struct {
	client *http.Client
	// upstreamURL is the full DoH URL requests are POSTed to; upstreamHost is
	// its host:port, used by the health probe. Both are stored as strings so
	// the hot path does not re-serialize a *url.URL for every request.
	upstreamURL  string
	upstreamHost string
	dohPath      string
	rate         *rateLimiter
	sem          chan struct{}
	maxBody      int64
	trustProxy   bool
	// rateDesc is the root endpoint's rate-limit line, formatted once at
	// startup so GET / does not run fmt.Sprintf on every request.
	rateDesc string
	started  time.Time

	// Cached upstream probe result so health checks do not perform a fresh
	// TCP+TLS handshake on every call.
	probeMu sync.Mutex
	probeAt time.Time
	probeOK bool
	// probeRunning marks an in-flight probe so concurrent health checks use
	// the last cached result instead of serializing behind the handshake.
	probeRunning bool
}

func getenv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getenvInt(key string, fallback, lo, hi int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	// strconv.Atoi accepts a leading "+", but net.Listen does not: a value
	// like "+8080" passed range validation and then died at bind time with
	// "listen tcp: lookup +8080: ..." instead of falling back. Reject it so
	// numeric env vars fall back the same way everywhere, including the
	// -healthcheck mode that reads PORT.
	if strings.HasPrefix(raw, "+") {
		return fallback
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < lo || v > hi {
		return fallback
	}
	return v
}

func getenvBool(key string, fallback bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch v {
	case "":
		return fallback
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return fallback
	}
}

// parseClientIPValue parses a single header or RemoteAddr value into a
// canonical client IP. IPv6 zone identifiers are stripped so they cannot be
// used to mint additional rate-limit identities for the same address. It is a
// package-level function (not a per-request closure) because it captures
// nothing.
func parseClientIPValue(value string) (netip.Addr, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, false
	}
	return ip.Unmap().WithZone(""), true
}

// parseForwardedIPValue accepts an IP literal, or an IP:port value when the
// trusted proxy is configured to preserve the source port in X-Forwarded-For.
func parseForwardedIPValue(value string) (netip.Addr, bool) {
	if ip, ok := parseClientIPValue(value); ok {
		return ip, true
	}
	addrPort, err := netip.ParseAddrPort(strings.TrimSpace(value))
	if err != nil {
		return netip.Addr{}, false
	}
	return addrPort.Addr().Unmap().WithZone(""), true
}

func parseClientIP(r *http.Request, trustProxy bool) netip.Addr {
	if trustProxy {
		// A trusted edge commonly appends the peer address to X-Forwarded-For.
		// Only the rightmost value is trustworthy in that model: the left side
		// can contain values supplied by the caller. Ignore CF-Connecting-IP,
		// which is not guaranteed to be overwritten by every ingress proxy.
		values := r.Header.Values("X-Forwarded-For")
		if len(values) > 0 {
			last := strings.TrimSpace(values[len(values)-1])
			if comma := strings.LastIndexByte(last, ','); comma >= 0 {
				last = strings.TrimSpace(last[comma+1:])
			}
			if ip, ok := parseForwardedIPValue(last); ok {
				return ip
			}
		}
	}

	if host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr)); err == nil {
		if ip, ok := parseClientIPValue(host); ok {
			return ip
		}
	}
	ip, _ := parseClientIPValue(r.RemoteAddr)
	return ip
}

// validateDoHPath rejects non-canonical public paths and paths that would
// shadow the reserved /health and / endpoints.
func validateDoHPath(dohPath string) error {
	if !strings.HasPrefix(dohPath, "/") {
		return fmt.Errorf("DOH_PATH must start with '/': %q", dohPath)
	}
	if strings.ContainsAny(dohPath, "?#%") {
		// Query/fragment delimiters and percent signs are forbidden to keep the
		// configured decoded path unambiguous with its escaped URL spelling.
		return fmt.Errorf("DOH_PATH must not contain '?', '#' or '%%': %q", dohPath)
	}
	if canonicalHTTPPath(dohPath) != dohPath {
		return fmt.Errorf("DOH_PATH must be canonical; repeated slashes and dot segments are not allowed: %q", dohPath)
	}
	switch dohPath {
	case "/", "/health":
		return fmt.Errorf("DOH_PATH %q conflicts with a reserved endpoint", dohPath)
	}
	return nil
}

// canonicalHTTPPath applies slash/dot-segment normalization while preserving
// one trailing slash. Requiring the configured path to already be canonical
// avoids endpoint ambiguity across clients and intermediaries.
//
// The caller (validateDoHPath) has already verified that p starts with "/".
func canonicalHTTPPath(p string) string {
	cleaned := path.Clean(p)
	if strings.HasSuffix(p, "/") && cleaned != "/" {
		cleaned += "/"
	}
	return cleaned
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// errorResponse is the body of every error reply.
type errorResponse struct {
	Error string `json:"error"`
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}

func isDNSMessageContentType(v string) bool {
	// Exact spellings (the usual client output) skip mime.ParseMediaType, which
	// allocates a parameter map on every call. Anything else takes the full
	// parse, so parameters and case variants are handled as before.
	if strings.EqualFold(v, dnsMessageMediaType) {
		return true
	}
	mediaType, _, err := mime.ParseMediaType(v)
	return err == nil && strings.EqualFold(mediaType, dnsMessageMediaType)
}

// hasSingleDNSMessageContentType rejects duplicate Content-Type fields rather
// than letting Header.Get silently select one value from an ambiguous message.
// Content-Type is a singleton field for this gateway's DoH request/response
// contract; intermediaries can otherwise disagree about which value applies.
func hasSingleDNSMessageContentType(header http.Header) bool {
	values := header.Values("Content-Type")
	return len(values) == 1 && isDNSMessageContentType(values[0])
}

// drainBoundedBody consumes a small upstream error response so the loopback
// HTTP connection can be reused. It reads at most limit+1 bytes: if the body
// exceeds the cap, the caller closes it and net/http discards that connection
// rather than allowing an unbounded error-body read. Repeated empty reads are
// bounded too, so a nonconforming reader cannot stall the handler indefinitely.
func drainBoundedBody(r io.Reader, limit int64) error {
	var buf [4096]byte
	remaining := limit + 1
	emptyReads := 0
	for remaining > 0 {
		readSize := min(int64(len(buf)), remaining)
		n, err := r.Read(buf[:int(readSize)])
		if n > 0 {
			remaining -= int64(n)
			emptyReads = 0
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
		if n == 0 {
			emptyReads++
			if emptyReads >= maxReadNoProgress {
				return io.ErrNoProgress
			}
		}
	}
	return nil
}

// drainUpstreamErrorBody avoids spending the full read budget on a response
// whose Content-Length already proves it cannot be fully drained within the
// configured cap. Closing that response will discard its connection anyway.
// Otherwise it returns read errors so the caller can preserve the upstream
// timeout contract even while draining an error response.
func drainUpstreamErrorBody(resp *http.Response, limit int64) error {
	if resp.ContentLength > limit {
		return nil
	}
	return drainBoundedBody(resp.Body, limit)
}

// dnsNameEnd validates a DNS name, including compression pointers, and returns
// the offset just past the name as it appears at the containing offset (the
// position after the first pointer when the name jumps).
//
// A name may follow at most one compression pointer. In a response, the
// pointer must target a recorded label boundary in a previously parsed name;
// unknown and non-name RDATA bytes are never eligible targets. The complete
// target name must end before the pointer itself. Rejecting nested pointers
// and overlapping targets bounds the expanded-name traversal. The expanded
// name length is capped at maxDNSNameBytes.
func dnsNameEnd(msg []byte, offset int, offsetFlags []uint8) (int, bool) {
	next := offset
	jumped := false
	// jumpLimit is only read after a pointer sets it (jumped is true), so it
	// needs no initial value.
	var jumpLimit int
	nameLen := 0
	for {
		if offset >= len(msg) || (jumped && offset >= jumpLimit) {
			return 0, false
		}
		labelLen := msg[offset]
		if jumped && len(offsetFlags) != 0 && dnsOffsetState(offsetFlags, offset) != dnsOffsetNameBoundary {
			return 0, false
		}
		switch {
		case labelLen == 0:
			nameLen++ // terminating root label
			if nameLen > maxDNSNameBytes {
				return 0, false
			}
			if jumped {
				return next, true
			}
			return offset + 1, true
		case labelLen&0xc0 == 0xc0:
			if offset+1 >= len(msg) || jumped {
				return 0, false
			}
			pointer := int(labelLen&0x3f)<<8 | int(msg[offset+1])
			// A pointer must target an earlier label-length octet, not the root
			// terminator or another compression pointer. Requiring a non-zero
			// label length also prevents nested pointer chains (RFC 9267, Section 2).
			if pointer < 12 || pointer >= offset {
				return 0, false
			}
			// The target's state is checked by the jumped test at the top of the
			// loop, which runs on the next iteration. A target must be a label
			// boundary recorded in a parsed name, so zero (unclassified), fixed
			// metadata, and non-name RDATA are all rejected there. The root
			// terminator is a recorded boundary but never a target, so it is
			// rejected here. Bytes of 0x40 and above are never recorded as label
			// boundaries, so the state check on the next pass rejects them.
			targetLabelLen := msg[pointer]
			if targetLabelLen == 0 {
				return 0, false
			}
			next = offset + 2
			jumpLimit = offset
			jumped = true
			offset = pointer
		case labelLen&0xc0 != 0:
			return 0, false
		default:
			labelEnd := offset + 1 + int(labelLen)
			if labelEnd > len(msg) || (jumped && labelEnd > jumpLimit) {
				return 0, false
			}
			// Label payload bytes must belong to the previously parsed name.
			// This stops a target from borrowing bytes from adjacent RR fields.
			if jumped && len(offsetFlags) != 0 {
				for i := offset + 1; i < labelEnd; i++ {
					if dnsOffsetState(offsetFlags, i) != dnsOffsetNameData {
						return 0, false
					}
				}
			}
			nameLen += 1 + int(labelLen)
			if nameLen > maxDNSNameBytes {
				return 0, false
			}
			offset += 1 + int(labelLen)
		}
	}
}

// dnsNameEndUncompressed validates an uncompressed DNS name and returns the
// offset just after it. It inspects label-length octets only, so arbitrary
// bytes inside a label (including 0xc0-0xff) are not mistaken for pointers.
func dnsNameEndUncompressed(msg []byte, offset int) (int, bool) {
	nameLen := 0
	for {
		if offset >= len(msg) {
			return 0, false
		}
		labelLen := msg[offset]
		if labelLen == 0 {
			// The label branch below rejects any name whose labels total 255 bytes
			// or more, so the labels never exceed 254 bytes and nameLen+1 (the root
			// label) fits within the 255-byte limit. No further length check is
			// needed here.
			return offset + 1, true
		}
		// Question names must be uncompressed. The 0x40 and 0x80 label forms
		// are reserved, and 0xc0 begins a compression pointer.
		if labelLen&0xc0 != 0 {
			return 0, false
		}
		labelSize := int(labelLen)
		if offset+1+labelSize > len(msg) {
			return 0, false
		}
		nameLen += 1 + labelSize
		if nameLen >= maxDNSNameBytes {
			// A terminating root label must also fit within the 255-byte limit.
			return 0, false
		}
		offset += 1 + labelSize
	}
}

// validEDNSOptions checks the TLV framing of an EDNS(0) OPT record's RDATA.
// Each option contains a 2-byte code, a 2-byte length, and exactly that many
// option-data bytes. Unknown option codes remain valid and are kept opaque.
// The caller guarantees start <= end <= len(msg).
func validEDNSOptions(msg []byte, start, end int) bool {
	for start < end {
		if end-start < 4 {
			return false
		}
		optionLen := int(binary.BigEndian.Uint16(msg[start+2 : start+4]))
		start += 4
		if optionLen > end-start {
			return false
		}
		start += optionLen
	}
	return true
}

// validTSIGRecord validates the structural fields of a response TSIG RR.
// The gateway does not authenticate the MAC, but it must not forward a
// malformed record as though it were a well-formed transaction signature.
// RFC 8945 requires CLASS=ANY, TTL=0, and an uncompressed Algorithm Name.
// The owner name may use ordinary DNS compression; canonicalization is only
// required when constructing the TSIG MAC input, which this gateway does not
// verify.
func validTSIGRecord(msg []byte, ownerEnd, rdataStart, rdataEnd int) bool {
	if binary.BigEndian.Uint16(msg[ownerEnd+2:ownerEnd+4]) != 255 ||
		binary.BigEndian.Uint32(msg[ownerEnd+4:ownerEnd+8]) != 0 {
		return false
	}

	algorithmEnd, ok := dnsNameEndUncompressed(msg, rdataStart)
	// A zero first byte is the root label, a one-byte name, so testing the byte
	// alone is equivalent to testing for a one-byte root name.
	if !ok || algorithmEnd > rdataEnd || msg[rdataStart] == 0 {
		return false // The algorithm name must be a non-root, uncompressed name.
	}
	// After Algorithm Name: Time Signed (6), Fudge (2), MAC Size (2),
	// MAC (variable), Original ID (2), Error (2), Other Len (2), Other Data.
	if rdataEnd-algorithmEnd < 16 {
		return false
	}
	macSize := int(binary.BigEndian.Uint16(msg[algorithmEnd+8 : algorithmEnd+10]))
	pos := algorithmEnd + 10
	if macSize > rdataEnd-pos-6 {
		return false
	}
	pos += macSize
	otherLen := int(binary.BigEndian.Uint16(msg[pos+4 : pos+6]))
	return otherLen == rdataEnd-(pos+6)
}

// dnsOffsetState and setDNSOffsetState pack four 2-bit offset states into each
// byte. The states are unclassified (zero), blocked (fixed metadata or
// non-name RDATA), name boundary (a label start or root terminator in a parsed
// name), and name data (label payload or pointer bytes in a parsed name). Only
// recorded name boundaries may be compression targets; the target's first
// label must be non-zero, so root terminators are traversal ends, not targets.
func dnsOffsetState(offsetFlags []uint8, offset int) uint8 {
	return (offsetFlags[offset>>2] >> uint((offset&3)*2)) & 0x03
}

func setDNSOffsetState(offsetFlags []uint8, offset int, state uint8) {
	index := offset >> 2
	shift := uint((offset & 3) * 2)
	mask := uint8(0x03 << shift)
	offsetFlags[index] = (offsetFlags[index] &^ mask) | (state << shift)
}

// markParsedDNSName records the byte span and label-length octets of a name
// that has already passed validation. A later compression pointer can then
// distinguish a genuine label boundary from payload bytes that merely happen
// to look like a standalone name.
func markParsedDNSName(msg []byte, start, end int, offsetFlags []uint8) {
	if len(offsetFlags) == 0 {
		return
	}
	for i := start; i < end; i++ {
		setDNSOffsetState(offsetFlags, i, dnsOffsetNameData)
	}
	for offset := start; offset < end; {
		labelLen := msg[offset]
		if labelLen == 0 {
			setDNSOffsetState(offsetFlags, offset, dnsOffsetNameBoundary)
			return
		}
		if labelLen&0xc0 != 0 {
			return
		}
		setDNSOffsetState(offsetFlags, offset, dnsOffsetNameBoundary)
		offset += 1 + int(labelLen)
	}
}

// markDNSNonNameOffsets marks fixed fields whose contents cannot be a DNS
// compression target, such as QTYPE/QCLASS and the fixed part of an RR.
func markDNSNonNameOffsets(offsetFlags []uint8, start, end int) {
	if len(offsetFlags) == 0 {
		return
	}
	for i := start; i < end; i++ {
		setDNSOffsetState(offsetFlags, i, dnsOffsetBlocked)
	}
}

// markDNSRDataOffsets blocks RDATA by default, then marks only fields whose
// RR wire format actually contains a compressible domain name. Unknown and
// non-name RDATA (for example, TXT character-strings) never become compression
// targets. Name-bearing fields are parsed in wire order so later names can
// point to earlier names in the same RDATA, as well as to prior parsed names.
func markDNSRDataOffsets(msg []byte, rtype uint16, start, end int, offsetFlags []uint8) bool {
	markDNSNonNameOffsets(offsetFlags, start, end)
	next := start
	parseName := func() bool {
		nameEnd, ok := dnsNameEnd(msg, next, offsetFlags)
		if !ok || nameEnd > end {
			return false
		}
		markParsedDNSName(msg, next, nameEnd, offsetFlags)
		next = nameEnd
		return true
	}
	parsePreference := func() bool {
		if end-next < 2 {
			return false
		}
		next += 2 // Preference/subtype fields are not compression targets.
		return true
	}
	parseCharacterString := func() bool {
		if next >= end {
			return false
		}
		stringLen := int(msg[next])
		next++
		if stringLen > end-next {
			return false
		}
		next += stringLen
		return true
	}

	switch rtype {
	case dnsTypeNS, dnsTypeMD, dnsTypeMF, dnsTypeCNAME,
		dnsTypeMB, dnsTypeMG, dnsTypeMR, dnsTypePTR:
		if !parseName() || next != end {
			return false
		}
	case dnsTypeSOA:
		if !parseName() || !parseName() || end-next != 20 {
			return false
		}
	case dnsTypeMINFO, dnsTypeRP:
		if !parseName() || !parseName() || next != end {
			return false
		}
	case dnsTypeMX, dnsTypeAFSDB, dnsTypeRT:
		if !parsePreference() || !parseName() || next != end {
			return false
		}
	case dnsTypeKX:
		// RFC 2230 explicitly prohibits compression in KX RDATA. Validate its
		// preference and uncompressed exchanger name, but keep every byte blocked
		// as a possible target for later compression pointers.
		if !parsePreference() {
			return false
		}
		nameEnd, ok := dnsNameEndUncompressed(msg, next)
		if !ok || nameEnd != end {
			return false
		}
	case dnsTypeSIG:
		// RFC 3597 recommends accepting legacy compressed signer names in SIG
		// records, although current senders must not create new compressed RDATA.
		if end-next < 18 {
			return false
		}
		next += 18 // Fixed SIG fields through Key Tag.
		if !parseName() || next >= end {
			return false
		}
	case dnsTypeNXT:
		// NXT is obsolete; accept its legacy next-domain compression form.
		if !parseName() || next >= end {
			return false
		}
	case dnsTypeSRV:
		// RFC 2782 prohibits compression, but RFC 3597 recommends that receivers
		// accept legacy compressed SRV targets from pre-RFC-2782 implementations.
		if end-next < 6 {
			return false
		}
		next += 6 // Priority, weight, and port.
		if !parseName() || next != end {
			return false
		}
	case dnsTypeNAPTR:
		// Parse the fixed order/preference and three character-strings before the
		// replacement name; RFC 3597 recommends accepting legacy compression here.
		if end-next < 4 {
			return false
		}
		next += 4
		if !parseCharacterString() || !parseCharacterString() || !parseCharacterString() || !parseName() || next != end {
			return false
		}
	case dnsTypePX:
		if !parsePreference() || !parseName() || !parseName() || next != end {
			return false
		}
	default:
		// Unknown or non-compressible RDATA stays blocked. The parser still
		// validates the enclosing RR length without guessing at its schema.
	}
	return true
}

// parseDNSMessage validates the DNS message structure and also returns qEnd,
// the offset just past the question section (QNAME + QTYPE + QCLASS). Callers
// can slice msg[12:qEnd] to compare validated question sections without
// re-parsing them. On failure qEnd is 0.
func parseDNSMessage(msg []byte, wantResponse bool) (qEnd int, ok bool) {
	if len(msg) < 12 {
		return 0, false
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if (flags&0x8000 != 0) != wantResponse {
		return 0, false
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	nsCount := int(binary.BigEndian.Uint16(msg[8:10]))
	arCount := int(binary.BigEndian.Uint16(msg[10:12]))
	if qdCount != 1 {
		return 0, false
	}
	// A query carries no answer or authority records. This gateway's query
	// profile accepts only EDNS(0) OPT in Additional; it does not authenticate
	// TSIG- or SIG(0)-signed client queries, so those records are rejected.
	if !wantResponse && (anCount != 0 || nsCount != 0) {
		return 0, false
	}

	recordCount := anCount + nsCount + arCount
	if recordCount > maxDNSRecords {
		return 0, false
	}
	// Only responses with records need compression-target tracking. Queries with
	// records can contain only one root-owned OPT record, so their owner name
	// cannot use a compression pointer. Pack four 2-bit offset states into each
	// byte to keep the response-side validation map bounded to one quarter of the
	// message. Typical responses fit the stack buffer, so validating them
	// allocates nothing. The buffer is declared only on this path, so queries
	// never pay to zero it.
	var offsetFlags []uint8
	if wantResponse && recordCount > 0 {
		var offsetStack [offsetStackBytes]uint8
		need := (len(msg) + 3) / 4
		if need <= len(offsetStack) {
			offsetFlags = offsetStack[:need]
		} else {
			offsetFlags = make([]uint8, need)
		}
	}

	// qdCount was required to be exactly one above, so parse the single
	// uncompressed question directly instead of looping over a count that
	// cannot repeat. Only label-length octets determine name encoding; bytes
	// inside a label are arbitrary and must not be scanned for pointer markers.
	offset, nameOK := dnsNameEndUncompressed(msg, 12)
	if !nameOK || offset+4 > len(msg) {
		return 0, false
	}
	markParsedDNSName(msg, 12, offset, offsetFlags)
	qEnd = offset + 4
	markDNSNonNameOffsets(offsetFlags, offset, qEnd) // QTYPE + QCLASS
	offset = qEnd

	sections := [...]int{anCount, nsCount, arCount}
	optSeen := false
	for section, sectionCount := range sections {
		for i := 0; i < sectionCount; i++ {
			recordStart := offset
			if offset, nameOK = dnsNameEnd(msg, offset, offsetFlags); !nameOK || offset+10 > len(msg) {
				return 0, false
			}
			ownerEnd := offset
			markParsedDNSName(msg, recordStart, ownerEnd, offsetFlags)
			rtype := binary.BigEndian.Uint16(msg[offset : offset+2])
			rdataLen := int(binary.BigEndian.Uint16(msg[offset+8 : offset+10]))
			rdataStart := offset + 10
			markDNSNonNameOffsets(offsetFlags, ownerEnd, rdataStart)
			if rdataStart+rdataLen > len(msg) {
				return 0, false
			}
			rdataEnd := rdataStart + rdataLen
			offset = rdataEnd

			if !wantResponse && rtype != dnsTypeOPT {
				return 0, false
			}
			if rtype == dnsTypeOPT {
				// EDNS permits one root-owned OPT pseudo-record anywhere in the
				// additional section. Other additional records (notably a final
				// TSIG or SIG(0)) may follow it, so track uniqueness separately
				// instead of requiring OPT to be the final record.
				// A validated owner name of exactly one byte is necessarily the
				// root label (0x00): regular labels and compression pointers
				// each need at least two bytes.
				if section != 2 || optSeen || ownerEnd != recordStart+1 {
					return 0, false
				}
				optSeen = true
				markDNSNonNameOffsets(offsetFlags, rdataStart, rdataEnd)
				if !validEDNSOptions(msg, rdataStart, rdataEnd) {
					return 0, false
				}
			} else if rtype == dnsTypeTSIG {
				// TSIG's algorithm name is never compressed and the RR has
				// mandatory CLASS/TTL and length-delimited RDATA fields. The
				// record is still not authenticated; only its wire structure is
				// checked here.
				markDNSNonNameOffsets(offsetFlags, rdataStart, rdataEnd)
				if !validTSIGRecord(msg, ownerEnd, rdataStart, rdataEnd) {
					return 0, false
				}
			} else if !markDNSRDataOffsets(msg, rtype, rdataStart, rdataEnd, offsetFlags) {
				return 0, false
			}
			// RFC 8945 requires TSIG to be the final Additional record. RFC
			// 2931 gives SIG(0) the same placement requirement; a SIG RR is a
			// SIG(0) when its Type Covered field (the first two RDATA bytes) is
			// zero. These checks preserve OPT's permitted placement flexibility
			// without accepting a signature followed by another record.
			if rtype == dnsTypeTSIG && (section != 2 || i != sectionCount-1) {
				return 0, false
			}
			if rtype == dnsTypeSIG &&
				binary.BigEndian.Uint16(msg[rdataStart:rdataStart+2]) == 0 &&
				(section != 2 || i != sectionCount-1) {
				return 0, false
			}
		}
	}

	// Trailing bytes after the last record are invalid; keep the documented
	// contract that qEnd is 0 on every failure path.
	if offset != len(msg) {
		return 0, false
	}
	return qEnd, true
}

// dnsQuestionEqual compares validated question sections. DNS names are
// case-insensitive ASCII labels, while QTYPE and QCLASS must match exactly.
// The parser guarantees that the question names are valid and uncompressed,
// and both end offsets come from parseDNSMessage, which already ensures
// aEnd >= 17 and that each offset is within its message; only the equality
// of the two ends needs to be checked here.
func dnsQuestionEqual(a []byte, aEnd int, b []byte, bEnd int) bool {
	if aEnd != bEnd {
		return false
	}
	// aEnd == bEnd was verified above, so both name sections share one end
	// offset; a single index serves both messages. The overwhelmingly common
	// case is a byte-identical echo; skip the fold-compare loop when it
	// already matches.
	if bytes.Equal(a[12:aEnd], b[12:bEnd]) {
		return true
	}
	nameEnd := aEnd - 4
	for i := 12; i < nameEnd; i++ {
		x, y := a[i], b[i]
		if x >= 'A' && x <= 'Z' {
			x += 'a' - 'A'
		}
		if y >= 'A' && y <= 'Z' {
			y += 'a' - 'A'
		}
		if x != y {
			return false
		}
	}
	return bytes.Equal(a[nameEnd:aEnd], b[nameEnd:bEnd])
}

// readLimited reads at most limit bytes from r and reports whether the source
// held more than that. sizeHint is a Content-Length, or a negative value when
// unknown; it pre-sizes the buffer to the advertised length plus one spare byte.
// The spare byte lets the loop observe io.EOF without growing, so a body that
// matches its Content-Length is read to EOF in a single allocation. A known
// zero-length body starts with only that one-byte sentinel. A missing or
// oversized hint starts at min(512, limit+1) bytes and doubles, never past
// limit+1, so lying hints or small limits cannot cause oversized allocations.
// Repeated zero-byte reads without an error are bounded by
// maxReadNoProgress.
//
// The loop reads directly instead of using bytes.Buffer.ReadFrom: ReadFrom
// demands 512 free bytes before every read, so it reallocated even when the
// hint was exact.
func readLimited(r io.Reader, limit, sizeHint int64) (data []byte, tooLarge bool, err error) {
	maxRead := limit + 1
	capacity := min(int64(512), maxRead)
	if sizeHint >= 0 && sizeHint <= limit {
		// Zero is a known empty body for HTTP requests and responses, not an
		// unknown-length hint. Keep one spare byte so Read can observe EOF (or
		// detect a lying zero-length hint) without a 512-byte initial buffer.
		capacity = sizeHint + 1
	}
	buf := make([]byte, 0, capacity)
	emptyReads := 0
	for {
		if len(buf) == cap(buf) {
			next := min(int64(cap(buf))*2, maxRead)
			grown := make([]byte, len(buf), next)
			copy(grown, buf)
			buf = grown
		}
		// Reads never go past limit+1 bytes in total. That holds without an
		// explicit clamp: cap(buf) starts at most at maxRead (see above) and
		// only grows to min(2*cap, maxRead), so cap(buf) <= maxRead always.
		p := buf[len(buf):cap(buf)]
		n, rerr := r.Read(p)
		buf = buf[:len(buf)+n]
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return nil, false, rerr
		}
		if n == 0 {
			emptyReads++
			if emptyReads >= maxReadNoProgress {
				return nil, false, io.ErrNoProgress
			}
			continue
		}
		emptyReads = 0
		if int64(len(buf)) >= maxRead {
			break
		}
	}
	if int64(len(buf)) > limit {
		return nil, true, nil
	}
	return buf, false, nil
}

// plainDNSParam returns the value of a query made of exactly one "dns="
// parameter whose value uses only base64url characters. Such a value needs no
// percent-decoding, and url.ParseQuery would return it unchanged, so the common
// GET form skips the map allocation. Any other shape reports false and the
// caller falls back to url.ParseQuery, which keeps every rejection unchanged.
func plainDNSParam(rawQuery string) (string, bool) {
	const prefix = "dns="
	if len(rawQuery) <= len(prefix) || rawQuery[:len(prefix)] != prefix {
		return "", false
	}
	v := rawQuery[len(prefix):]
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return "", false
		}
	}
	return v, true
}

// dnsQueryEncoding decodes the GET dns parameter: RFC 4648 base64url without
// padding, in strict mode. The default decoder ignores the unused padding bits
// of the final character, so a non-canonical spelling decoded to the same DNS
// message and produced a second, distinct GET URL for it. Strict mode rejects
// those spellings, so each message has exactly one accepted GET form.
var dnsQueryEncoding = base64.RawURLEncoding.Strict()

// readDNSQuery extracts and validates the DNS wire message from a DoH
// request, returning the message along with qEnd, the offset just past its
// question section, so the caller can compare question sections without a
// second parse. The encoded ceiling is base64.RawURLEncoding.EncodedLen(maxBody),
// which bounds the decoded size of a GET query; it is derived here rather than
// passed in, so it cannot drift from maxBody. The absolute defaultMaxGetQuerySize
// ceiling is applied independently. The status return is a non-zero HTTP status
// code on failure. bodyConsumed reports whether a POST body reached EOF, which
// tells the caller it is safe to clear the short body-read deadline.
func readDNSQuery(r *http.Request, maxBody int64) ([]byte, int, int, bool) {
	var msg []byte
	// bodyConsumed is true only when a POST body reached EOF. The caller uses
	// this to decide whether it is safe to clear the short connection read
	// deadline; early rejections and size-limit exits can leave unread bytes for
	// net/http to discard after the handler returns.
	bodyConsumed := false
	if r.Method == http.MethodPost {
		if !hasSingleDNSMessageContentType(r.Header) {
			return nil, 0, http.StatusUnsupportedMediaType, false
		}
		if r.ContentLength > maxBody {
			return nil, 0, http.StatusRequestEntityTooLarge, false
		}
		body, tooLarge, err := readLimited(r.Body, maxBody, r.ContentLength)
		if err != nil {
			return nil, 0, http.StatusBadRequest, false
		}
		if tooLarge {
			return nil, 0, http.StatusRequestEntityTooLarge, false
		}
		bodyConsumed = true
		msg = body
	} else {
		// Fail fast only when a long raw query has no "&" separator. Extra
		// parameters are tolerated, so the total query may exceed the DNS
		// encoding ceiling while its dns value remains valid. MaxHeaderBytes
		// bounds the amount of query data parsed when multiple parameters exist.
		rawQuery := r.URL.RawQuery
		if len(rawQuery) > maxGetQueryFastFail && !strings.Contains(rawQuery, "&") {
			return nil, 0, http.StatusRequestURITooLong, false
		}
		encoded, plain := plainDNSParam(rawQuery)
		if !plain {
			values, err := url.ParseQuery(rawQuery)
			if err != nil {
				return nil, 0, http.StatusBadRequest, false
			}
			dnsValues := values["dns"]
			if len(dnsValues) != 1 || dnsValues[0] == "" {
				return nil, 0, http.StatusBadRequest, false
			}
			encoded = dnsValues[0]
		}
		maxEncoded := base64.RawURLEncoding.EncodedLen(int(maxBody))
		if len(encoded) > maxEncoded || len(encoded) > defaultMaxGetQuerySize {
			return nil, 0, http.StatusRequestURITooLong, false
		}
		// Go's base64 decoder ignores CR and LF, but raw base64url values in
		// RFC 8484 query parameters must not contain line breaks. Reject them
		// before decoding so malformed input cannot be silently normalized. Only
		// the fallback can carry them: plainDNSParam admits base64url characters
		// alone, so the fast path needs no scan.
		if !plain && strings.ContainsAny(encoded, "\r\n") {
			return nil, 0, http.StatusBadRequest, false
		}
		// len(encoded) <= maxEncoded (= EncodedLen(maxBody)) already bounds the
		// decoded length by maxBody, since raw base64url decodes to at most n*6/8
		// bytes, so no separate decoded-size check is needed here.
		decoded, err := dnsQueryEncoding.DecodeString(encoded)
		if err != nil {
			return nil, 0, http.StatusBadRequest, false
		}
		msg = decoded
	}

	qEnd, ok := parseDNSMessage(msg, false)
	if !ok {
		return nil, 0, http.StatusBadRequest, bodyConsumed
	}
	return msg, qEnd, 0, bodyConsumed
}

// upstreamReady reports whether the fixed loopback DoH upstream accepts TLS
// connections, caching the result briefly so health checks do not perform a
// fresh TCP+TLS handshake on every call. It intentionally avoids doing a full
// DoH exchange so the health endpoint stays cheap.
//
// The probe must complete a real TLS handshake before closing. A bare TCP
// dial-and-close makes dnscrypt-proxy's local DoH server log a spurious
// "http: TLS handshake error ... EOF" on every /health check, because Go's
// net/http logs any connection that closes before the handshake finishes.
func (s *server) upstreamReady() bool {
	s.probeMu.Lock()
	if time.Since(s.probeAt) < upstreamProbeCacheTTL {
		ok := s.probeOK
		s.probeMu.Unlock()
		return ok
	}
	if s.probeRunning {
		// Another health check is already performing the handshake. Return
		// the last cached result rather than blocking this caller for up to
		// upstreamProbeTimeout; the next check after the probe completes sees
		// the fresh result.
		ok := s.probeOK
		s.probeMu.Unlock()
		return ok
	}
	s.probeRunning = true
	s.probeMu.Unlock()

	ok := s.probeUpstream()

	s.probeMu.Lock()
	s.probeRunning = false
	s.probeAt = time.Now()
	s.probeOK = ok
	s.probeMu.Unlock()
	return ok
}

func (s *server) probeUpstream() bool {
	// One context deadline covers both the TCP dial and the TLS handshake, so
	// the probe really is bounded by upstreamProbeTimeout in total. A
	// Dialer.Timeout plus a separate post-dial deadline would allow up to
	// twice that. HandshakeContext closes the connection when the deadline
	// expires, and the probe shares the transport's read-only
	// loopbackTLSConfig instead of allocating a new one.
	ctx, cancel := context.WithTimeout(context.Background(), upstreamProbeTimeout)
	defer cancel()
	rawConn, err := probeDialer.DialContext(ctx, "tcp", s.upstreamHost)
	if err != nil {
		return false
	}
	// tls.Conn.Close also closes the underlying connection.
	conn := tls.Client(rawConn, loopbackTLSConfig)
	defer conn.Close()
	return conn.HandshakeContext(ctx) == nil
}

// allowGetOrHead reports whether the request method is GET or HEAD. For any
// other method it writes a 405 response with an Allow header and returns
// false, so the read-only /health and / handlers share one guard.
func allowGetOrHead(w http.ResponseWriter, r *http.Request) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		return true
	}
	w.Header().Set("Allow", "GET, HEAD")
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	return false
}

// rateDescription is the root endpoint's rate-limit line. The client identity
// matches the limiter's keying: an IPv4 address, or the /64 prefix of an IPv6
// address. The line is formatted once at startup and reused for every request.
func rateDescription(limit, windowSec int) string {
	return fmt.Sprintf("%d requests/%ds per client (IPv4 address or IPv6 /64)", limit, windowSec)
}

// healthResponse and rootResponse have fixed fields, so typed structs replace
// the per-request maps. Declaration order is the JSON key order and is kept
// alphabetical.
type healthResponse struct {
	Service string `json:"service"`
	Status  string `json:"status"`
	Uptime  string `json:"uptime"`
}

type rootResponse struct {
	Endpoint  string `json:"endpoint"`
	RateLimit string `json:"rateLimit"`
	Service   string `json:"service"`
}

func (s *server) health(w http.ResponseWriter, r *http.Request) {
	boundUnreadRequestBody(w, r)
	if !allowGetOrHead(w, r) {
		return
	}
	status, state := http.StatusOK, "ok"
	if !s.upstreamReady() {
		status, state = http.StatusServiceUnavailable, "starting"
	}
	writeJSON(w, status, healthResponse{
		Service: serviceName,
		Status:  state,
		Uptime:  time.Since(s.started).Round(time.Second).String(),
	})
}

func (s *server) root(w http.ResponseWriter, r *http.Request) {
	boundUnreadRequestBody(w, r)
	if !allowGetOrHead(w, r) {
		return
	}
	writeJSON(w, http.StatusOK, rootResponse{
		Endpoint:  s.dohPath,
		RateLimit: s.rateDesc,
		Service:   serviceName,
	})
}

// unavailableRetryAfter1 answers 503 with a one-second Retry-After hint. The
// concurrency-gate, client-table-capacity and invalid-client-IP paths share
// this response.
func unavailableRetryAfter1(w http.ResponseWriter, msg string) {
	w.Header().Set("Retry-After", "1")
	writeError(w, http.StatusServiceUnavailable, msg)
}

// boundUnreadRequestBody prevents net/http's post-handler body cleanup from
// waiting for the full server ReadTimeout when a handler rejects a request or
// leaves its body unused. A fully consumed DoH POST clears this deadline after
// EOF so it cannot interfere with the upstream request.
func boundUnreadRequestBody(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil && r.Body != http.NoBody {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyReadTimeout))
	}
}

// writeUpstreamFailure answers a failed upstream step. A deadline expiry is a
// 504, the gateway's timeout contract; any other failure, including a nil err,
// is a 502 carrying badGatewayMsg.
func writeUpstreamFailure(w http.ResponseWriter, err error, badGatewayMsg string) {
	if errors.Is(err, context.DeadlineExceeded) {
		writeError(w, http.StatusGatewayTimeout, "dns upstream timeout")
		return
	}
	writeError(w, http.StatusBadGateway, badGatewayMsg)
}

// doh handles requests for the configured DoH path only. ServeHTTP dispatches
// matching paths here, and validateDoHPath keeps the reserved /health and /
// paths free, so no additional path check is needed inside the handler.
func (s *server) doh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		boundUnreadRequestBody(w, r)
		w.Header().Set("Allow", "GET, POST")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	// Acquire the concurrency slot before reading or decoding request data.
	// This keeps body parsing and base64 work bounded under a burst of unique
	// client IPs, which is important on the 0.25-vCPU tier.
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		boundUnreadRequestBody(w, r)
		unavailableRetryAfter1(w, "server concurrency limit reached")
		return
	}

	ip := parseClientIP(r, s.trustProxy)
	rateDecision, retryAfter := s.rate.allowWithRetryAfter(ip)
	switch rateDecision {
	case rateAllowed:
		// Continue with request validation and forwarding.
	case rateExceeded:
		boundUnreadRequestBody(w, r)
		w.Header().Set("Retry-After", strconv.FormatUint(retryAfter, 10))
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	case rateCapacityReached:
		boundUnreadRequestBody(w, r)
		unavailableRetryAfter1(w, "client tracking capacity reached")
		return
	case rateInvalidAddress:
		boundUnreadRequestBody(w, r)
		unavailableRetryAfter1(w, "client IP address unavailable")
		return
	}

	// Start the short read deadline only after admission succeeds, so time
	// spent waiting for the rate-limit shard or scheduler does not consume the
	// client's body-read budget. GET bodies are not part of DoH input and remain
	// unread under the same bounded-cleanup deadline.
	boundUnreadRequestBody(w, r)

	query, qEnd, status, bodyConsumed := readDNSQuery(r, s.maxBody)
	// bodyConsumed is only ever set for POST, so it alone identifies a body
	// that reached EOF.
	if bodyConsumed {
		// Clear the short body deadline only after reaching EOF. Once the body
		// has been consumed, net/http starts a background read on the connection
		// to detect client disconnects; leaving the 2-second deadline armed would
		// time out that read while the request waits for the upstream and cancel
		// valid slow lookups. For early rejections or oversized streaming bodies,
		// keep the deadline armed so net/http's post-handler body discard cannot
		// be held open indefinitely by an unfinished client upload.
		_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
	}
	if status != 0 {
		msg := "invalid DNS query"
		switch status {
		case http.StatusUnsupportedMediaType:
			msg = "Content-Type must be application/dns-message"
		case http.StatusRequestEntityTooLarge:
			msg = "DNS message exceeds configured size limit"
		case http.StatusRequestURITooLong:
			msg = "dns query parameter too large"
		}
		writeError(w, status, msg)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), upstreamTimeout)
	defer cancel()

	uReq, err := http.NewRequestWithContext(ctx, http.MethodPost, s.upstreamURL, bytes.NewReader(query))
	if err != nil {
		writeError(w, http.StatusBadGateway, "dns upstream unavailable")
		return
	}
	uReq.Header.Set("Accept", dnsMessageMediaType)
	uReq.Header.Set("Content-Type", dnsMessageMediaType)

	resp, err := s.client.Do(uReq)
	if err != nil {
		writeUpstreamFailure(w, err, "dns upstream unavailable")
		return
	}
	defer resp.Body.Close()

	// net/http consumes interim 1xx responses. RFC 8484 describes 2xx status
	// codes for valid DNS responses, but this gateway deliberately requires
	// exactly 200 from its fixed local dnscrypt-proxy integration.
	if resp.StatusCode != http.StatusOK {
		writeUpstreamFailure(w, drainUpstreamErrorBody(resp, s.maxBody), "dns upstream returned an invalid HTTP status")
		return
	}
	if !hasSingleDNSMessageContentType(resp.Header) {
		writeUpstreamFailure(w, drainUpstreamErrorBody(resp, s.maxBody), "dns upstream returned an invalid content type")
		return
	}
	if resp.ContentLength > s.maxBody {
		writeError(w, http.StatusBadGateway, "dns upstream response exceeds configured size limit")
		return
	}

	// The per-request deadline also covers the body read.
	body, tooLarge, err := readLimited(resp.Body, s.maxBody, resp.ContentLength)
	if err != nil {
		writeUpstreamFailure(w, err, "invalid DNS response from upstream")
		return
	}
	if tooLarge {
		writeError(w, http.StatusBadGateway, "invalid DNS response from upstream")
		return
	}
	// parseDNSMessage validates the response and returns the offset just past
	// its question section, so the question comparison below needs no second
	// parse of either message.
	respQEnd, ok := parseDNSMessage(body, true)
	if !ok {
		writeError(w, http.StatusBadGateway, "invalid DNS response from upstream")
		return
	}
	// Both messages passed parseDNSMessage, so each is at least 12 bytes and
	// qEnd/respQEnd mark the end of each question section.
	if !bytes.Equal(body[:2], query[:2]) {
		writeError(w, http.StatusBadGateway, "DNS response ID mismatch")
		return
	}
	queryFlags := binary.BigEndian.Uint16(query[2:4])
	responseFlags := binary.BigEndian.Uint16(body[2:4])
	if queryFlags&dnsOpcodeMask != responseFlags&dnsOpcodeMask {
		writeError(w, http.StatusBadGateway, "DNS response opcode mismatch")
		return
	}
	if !dnsQuestionEqual(query, qEnd, body, respQEnd) {
		writeError(w, http.StatusBadGateway, "DNS response question mismatch")
		return
	}

	w.Header().Set("Content-Type", dnsMessageMediaType)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// ServeHTTP dispatches on the decoded request path without ServeMux's automatic
// dot-segment/repeated-slash redirects. This keeps unknown paths consistently
// JSON 404s and avoids turning malformed POST paths into redirected requests.
func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// URL.Path is decoded by net/http. Without this guard, an alternate escaped
	// spelling such as "/%68ealth" or "/dns%2Dquery" would dispatch to the same
	// endpoint as its canonical spelling. RawPath is set when the request's
	// escaped path differs from Go's canonical escaping of Path; reject those
	// aliases rather than silently normalizing them.
	if r.URL.RawPath != "" {
		boundUnreadRequestBody(w, r)
		writeError(w, http.StatusNotFound, "not found")
		return
	}

	switch r.URL.Path {
	case "/health":
		s.health(w, r)
	case s.dohPath:
		s.doh(w, r)
	case "/":
		s.root(w, r)
	default:
		boundUnreadRequestBody(w, r)
		writeError(w, http.StatusNotFound, "not found")
	}
}

// healthcheckURL returns the loopback /health address for the configured PORT.
// The container health check runs the gateway binary, so it uses getenvInt's
// validation and fallback rather than a shell re-implementation that can drift.
func healthcheckURL() string {
	return "http://127.0.0.1:" + strconv.Itoa(getenvInt("PORT", defaultPort, 1, 65535)) + "/health"
}

// runHealthcheck returns 0 only when target reports this gateway as healthy.
// The bounded JSON check prevents an unrelated local listener returning HTTP
// 200 from making the container appear healthy.
func runHealthcheck(target string) int {
	client := &http.Client{
		// This probe is only for the gateway's local listener. Proxy is left
		// unset, so the Transport never reads proxy settings from the
		// environment. Redirects are not followed, so a redirect to some other
		// service cannot produce a false-positive health result.
		Transport: &http.Transport{
			// The health endpoint is local, but a wrong listener on this port
			// must not make a one-shot probe accept the transport's much larger default header allowance.
			MaxResponseHeaderBytes: defaultMaxHeaderBytes,
		},
		Timeout: 2 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get(target)
	if err != nil {
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ContentLength > maxHealthcheckBodyBytes {
		return 1
	}
	body, tooLarge, err := readLimited(resp.Body, maxHealthcheckBodyBytes, resp.ContentLength)
	if err != nil || tooLarge {
		return 1
	}
	var health healthResponse
	if err := json.Unmarshal(body, &health); err != nil {
		return 1
	}
	if health.Service != serviceName || health.Status != "ok" {
		return 1
	}
	return 0
}

// newUpstreamTransport bounds upstream connection concurrency and response
// headers. The upstream is a fixed local service, but malformed or unexpected
// headers should not consume substantially more memory than inbound headers.
func newUpstreamTransport(concurrency int) *http.Transport {
	return &http.Transport{
		// Proxy is left nil (the zero value), so the loopback upstream never
		// uses an environment-configured proxy.
		TLSClientConfig:        loopbackTLSConfig,
		MaxIdleConns:           concurrency,
		MaxIdleConnsPerHost:    concurrency,
		MaxConnsPerHost:        concurrency,
		IdleConnTimeout:        30 * time.Second,
		DisableCompression:     true,
		MaxResponseHeaderBytes: int64(defaultMaxHeaderBytes),
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		os.Exit(runHealthcheck(healthcheckURL()))
	}
	port := strconv.Itoa(getenvInt("PORT", defaultPort, 1, 65535))
	dohPath := getenv("DOH_PATH", defaultDoHPath)
	rateLimit := getenvInt("RATE_LIMIT", defaultRateLimit, 1, maxRateLimit)
	rateWindow := getenvInt("RATE_WINDOW_SECONDS", defaultRateWindowSec, 1, maxRateWindowSec)
	maxBody := getenvInt("MAX_DNS_MESSAGE_BYTES", defaultMaxBodyBytes, minMaxBodyBytes, maxMaxBodyBytes)
	// concLimit, not maxConcurrency: the latter is the env-var validation bound.
	concLimit := getenvInt("MAX_CONCURRENCY", defaultConcurrency, 1, maxConcurrency)
	maxClients := getenvInt("MAX_CLIENT_IPS", defaultClientEntries, shardCount, maxClientEntries)
	trustProxy := getenvBool("TRUST_PROXY_HEADERS", false)

	if err := validateDoHPath(dohPath); err != nil {
		log.Fatalf("invalid DOH_PATH: %v", err)
	}

	// The upstream deadline is owned by the per-request context created in
	// doh (upstreamTimeout). Do not also set http.Client.Timeout or
	// ResponseHeaderTimeout here, or partial timeout behavior becomes hard to
	// reason about.
	transport := newUpstreamTransport(concLimit)

	s := &server{
		client: &http.Client{
			Transport: transport,
			// Do not follow redirects: the gateway must validate the actual
			// upstream response status before forwarding anything to clients.
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		upstreamURL:  fixedUpstreamURL,
		upstreamHost: fixedUpstreamHost,
		dohPath:      dohPath,
		rate:         newRateLimiter(rateLimit, rateWindow, maxClients),
		sem:          make(chan struct{}, concLimit),
		maxBody:      int64(maxBody),
		trustProxy:   trustProxy,
		rateDesc:     rateDescription(rateLimit, rateWindow),
		started:      time.Now(),
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	go func() {
		t := time.NewTicker(cleanupInterval(rateWindow))
		defer t.Stop()
		for {
			select {
			case <-t.C:
				s.rate.cleanup()
			case <-ctx.Done():
				return
			}
		}
	}()

	h := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       requestReadTimeout,
		// WriteTimeout is reset by net/http when a request's headers are
		// read, so it overlaps the 7s request-read window instead of
		// starting after it. 13s (7s read + 6s upstream) covers the worst
		// case where a slow body consumes the full read interval and the
		// upstream then uses its full deadline.
		WriteTimeout:   responseWriteTimeout,
		IdleTimeout:    30 * time.Second,
		MaxHeaderBytes: defaultMaxHeaderBytes,
	}

	// Bind before announcing startup so an invalid or occupied port is
	// reported here instead of racing with a signal in the goroutine below.
	listener, err := net.Listen("tcp", ":"+port)
	if err != nil {
		log.Fatalf("listen on :%s: %v", port, err)
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- h.Serve(listener)
	}()
	log.Printf("DoH gateway listening on :%s path=%s upstream=%s rate=%d/%ds maxClients=%d maxConcurrency=%d maxBody=%d trustProxy=%t",
		port, dohPath, fixedUpstreamURL, rateLimit, rateWindow, maxClients, concLimit, maxBody, trustProxy)

	select {
	case <-ctx.Done():
		log.Printf("shutdown signal received; draining in-flight requests")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err := h.Shutdown(shutdownCtx); err != nil {
			log.Printf("graceful shutdown failed: %v; forcing close", err)
			_ = h.Close()
		}
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	}
}
