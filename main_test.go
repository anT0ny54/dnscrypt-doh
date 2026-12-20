package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"math/rand"
	"mime"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func testQuery(id byte) []byte {
	return []byte{
		0x12, id, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x01, 0x00, 0x01,
	}
}

func testResponse(query []byte) []byte {
	body := append([]byte(nil), query...)
	body[2] = 0x81
	body[3] = 0x80
	body[6] = 0x00
	body[7] = 0x01
	body = append(body,
		0xc0, 0x0c,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x00, 0x3c,
		0x00, 0x04,
		93, 184, 216, 34,
	)
	return body
}

func testResponseWithPrefixedCompressedOwner(query []byte) []byte {
	body := append([]byte(nil), query...)
	body[2] = 0x81
	body[3] = 0x80
	body[6] = 0x00
	body[7] = 0x01
	// The owner name is "www" followed by a pointer to the prior question
	// name. This is the valid labels-then-pointer form of DNS compression.
	body = append(body,
		0x03, 'w', 'w', 'w', 0xc0, 0x0c,
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x00, 0x3c,
		0x00, 0x04,
		93, 184, 216, 34,
	)
	return body
}

func testSIGRDATA(typeCovered uint16) []byte {
	return []byte{
		byte(typeCovered >> 8), byte(typeCovered),
		1, 0, // Algorithm and labels.
		0, 0, 0, 60, // Original TTL.
		0, 0, 0, 1, // Signature expiration.
		0, 0, 0, 1, // Signature inception.
		0, 1, // Key tag.
		0, 0xaa, // Root signer name and one signature octet.
	}
}

func testTSIGRDATA() []byte {
	return []byte{
		0x0b, 'h', 'm', 'a', 'c', '-', 's', 'h', 'a', '2', '5', '6', 0, // Algorithm Name.
		0, 0, 0, 0, 0, 1, // Time Signed (48 bits).
		0x01, 0x2c, // Fudge = 300 seconds.
		0, 1, 0xaa, // MAC Size = 1, MAC = 0xaa.
		0x12, 0x34, // Original ID.
		0, 0, // Error.
		0, 0, // Other Len = 0.
	}
}

func testTSIGRecord(owner, rdata []byte, class uint16, ttl uint32) []byte {
	rr := append([]byte(nil), owner...)
	rr = append(rr,
		0x00, 0xfa, // TYPE = TSIG.
		byte(class>>8), byte(class),
		byte(ttl>>24), byte(ttl>>16), byte(ttl>>8), byte(ttl),
		byte(len(rdata)>>8), byte(len(rdata)),
	)
	return append(rr, rdata...)
}

func validTestTSIGRecord() []byte {
	owner := []byte{3, 'k', 'e', 'y', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
	return testTSIGRecord(owner, testTSIGRDATA(), 255, 0)
}

func testResponseWithAnswerOwnerPointer(query []byte, target int) []byte {
	body := append([]byte(nil), query...)
	body[2] = 0x81
	body[3] = 0x80
	body[6] = 0x00
	body[7] = 0x01
	body = append(body,
		byte(0xc0|target>>8), byte(target),
		0x00, 0x01,
		0x00, 0x01,
		0x00, 0x00, 0x00, 0x3c,
		0x00, 0x04,
		93, 184, 216, 34,
	)
	return body
}

func queryWithQName(id byte, qname []byte) []byte {
	body := []byte{
		0x12, id, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	body = append(body, qname...)
	body = append(body, 0x00, 0x01, 0x00, 0x01)
	return body
}

// queryWithAdditional builds a one-question query whose additional section
// holds a single record of the given type (OPT/41 is the only valid choice).
func queryWithAdditional(id byte, rtype uint16) []byte {
	body := []byte{
		0x12, id, 0x01, 0x00, // ID, standard query flags
		0x00, 0x01, // QDCOUNT = 1
		0x00, 0x00, // ANCOUNT = 0
		0x00, 0x00, // NSCOUNT = 0
		0x00, 0x01, // ARCOUNT = 1
		0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00,
		0x00, 0x01, // QTYPE = A
		0x00, 0x01, // QCLASS = IN
		// Additional record: root owner name, given type, class 4096 (UDP
		// payload size for OPT), zero TTL, empty RDATA.
		0x00,
		byte(rtype >> 8), byte(rtype),
		0x10, 0x00,
		0x00, 0x00, 0x00, 0x00,
		0x00, 0x00,
	}
	return body
}

func queryWithOPTOptions(id byte, options []byte) []byte {
	body := queryWithAdditional(id, dnsTypeOPT)
	body[38] = byte(len(options) >> 8)
	body[39] = byte(len(options))
	return append(body, options...)
}

func testResourceRecord(rtype uint16, rdata []byte) []byte {
	rr := []byte{
		0x00, // root owner name
		byte(rtype >> 8), byte(rtype),
		0x00, 0x01, // IN class
		0x00, 0x00, 0x00, 0x00, // zero TTL
		byte(len(rdata) >> 8), byte(len(rdata)),
	}
	return append(rr, rdata...)
}

type trackingBody struct {
	read bool
}

type readDeadlineRecorder struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *readDeadlineRecorder) SetReadDeadline(deadline time.Time) error {
	w.deadlines = append(w.deadlines, deadline)
	return nil
}

func (b *trackingBody) Read(_ []byte) (int, error) {
	b.read = true
	return 0, io.EOF
}

func (b *trackingBody) Close() error {
	return nil
}

type countingReader struct {
	remaining int
	read      int
}

type noProgressReader struct{}

func (noProgressReader) Read([]byte) (int, error) {
	return 0, nil
}

func (r *countingReader) Read(p []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	if len(p) > r.remaining {
		p = p[:r.remaining]
	}
	n := len(p)
	for i := range p {
		p[i] = 'x'
	}
	r.remaining -= n
	r.read += n
	return n, nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

// errReadCloser is a response body whose every read fails with err. It stands
// in for an upstream body that the per-request deadline cut off mid-transfer.
type errReadCloser struct {
	err error
}

func (b errReadCloser) Read([]byte) (int, error) { return 0, b.err }

func (errReadCloser) Close() error { return nil }

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func newTestGateway(upstream string) *server {
	u, err := url.Parse(upstream)
	if err != nil {
		panic(err)
	}
	return &server{
		client: &http.Client{
			Transport: http.DefaultTransport,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		upstreamURL:  upstream,
		upstreamHost: u.Host,
		dohPath:      defaultDoHPath,
		rate:         newRateLimiter(99, 60, 256),
		sem:          make(chan struct{}, 2),
		maxBody:      defaultMaxBodyBytes,
		trustProxy:   false,
		started:      time.Now(),
	}
}

// allow is a test-only convenience wrapper around allowWithRetryAfter; the
// production handler uses allowWithRetryAfter directly to also get the
// Retry-After value.
func (r *rateLimiter) allow(ip netip.Addr) rateLimitResult {
	result, _ := r.allowWithRetryAfter(ip)
	return result
}

// validDNSMessage is a test-only convenience wrapper around parseDNSMessage;
// the production handler uses parseDNSMessage directly to also get qEnd.
func validDNSMessage(msg []byte, wantResponse bool) bool {
	_, ok := parseDNSMessage(msg, wantResponse)
	return ok
}

func TestValidDNSMessages(t *testing.T) {
	query := testQuery(1)
	response := testResponse(query)
	if !validDNSMessage(query, false) {
		t.Fatal("expected query to validate")
	}
	if !validDNSMessage(response, true) {
		t.Fatal("expected response to validate")
	}
	// Turn the answer's name pointer (bytes 29-30) into a forward pointer to
	// offset 64, which must be rejected.
	bad := append([]byte(nil), response...)
	bad[30] = 0x40
	if validDNSMessage(bad, true) {
		t.Fatal("expected malformed DNS name to be rejected")
	}
}

func TestValidDNSMessageRejectsForwardCompressionPointer(t *testing.T) {
	qname := []byte{0xc0, 0x10, 0x00, 0x01, 0x00, 0x01}
	query := queryWithQName(10, qname)
	if validDNSMessage(query, false) {
		t.Fatal("expected forward compression pointer to be rejected")
	}
}

func TestValidDNSResponseAcceptsLabelPrefixBeforeCompressionPointer(t *testing.T) {
	response := testResponseWithPrefixedCompressedOwner(testQuery(55))
	if !validDNSMessage(response, true) {
		t.Fatal("expected an uncompressed label prefix followed by a backward pointer to validate")
	}
}

func TestValidDNSResponseRejectsCompressionPointerToRootTerminator(t *testing.T) {
	response := testResponse(testQuery(11))
	// Offset 24 is the question's root terminator. A pointer must target a
	// non-empty label-length octet, not the terminator itself.
	response[30] = 0x18
	if validDNSMessage(response, true) {
		t.Fatal("expected pointer to a root terminator to be rejected")
	}
}

func TestValidDNSResponseRejectsNestedCompressionPointer(t *testing.T) {
	response := testResponse(testQuery(12))
	response[7] = 2 // Add a second answer record.
	// The first answer owner starts at offset 29 and is itself a pointer to the
	// question name. The second answer must not point to that pointer.
	response = append(response, []byte{
		0xc0, 0x1d, // owner pointer to the first answer's pointer
		0x00, 0x01, // A
		0x00, 0x01, // IN
		0x00, 0x00, 0x00, 0x3c, // TTL
		0x00, 0x00, // empty RDATA
	}...)
	if validDNSMessage(response, true) {
		t.Fatal("expected nested compression pointer to be rejected")
	}
}

func TestParseDNSQueryWithOPTDoesNotAllocateOffsetMap(t *testing.T) {
	query := append(testQuery(73),
		0x00,       // root-owned OPT
		0x00, 0x29, // TYPE 41
		0x10, 0x00, // UDP payload size
		0x00, 0x00, 0x00, 0x00, // extended RCODE, version, flags
		0x00, 0x00, // empty options
	)
	query[11] = 1 // One Additional record.
	allocations := testing.AllocsPerRun(100, func() {
		if _, ok := parseDNSMessage(query, false); !ok {
			panic("valid OPT query was rejected")
		}
	})
	if allocations != 0 {
		t.Fatalf("parseDNSMessage allocated %.1f objects for a query with OPT; want 0", allocations)
	}
}

func TestDNSOffsetStatePacking(t *testing.T) {
	// 0 is the unclassified state: a byte no parsed field has claimed.
	want := []uint8{0, dnsOffsetBlocked, dnsOffsetNameBoundary, dnsOffsetNameData, dnsOffsetNameBoundary, 0, dnsOffsetBlocked, dnsOffsetNameBoundary, dnsOffsetNameData, dnsOffsetBlocked, 0}
	packed := make([]uint8, (len(want)+3)/4)
	for offset, state := range want {
		setDNSOffsetState(packed, offset, state)
	}
	for offset, state := range want {
		if got := dnsOffsetState(packed, offset); got != state {
			t.Fatalf("dnsOffsetState(%d) = %d, want %d", offset, got, state)
		}
	}
}

func TestValidDNSResponseRejectsCompressionPointerIntoQuestionLabelPayload(t *testing.T) {
	// The QNAME is one 3-octet label whose payload happens to encode the
	// standalone name "x." when interpreted from its second byte. A pointer
	// into that payload is not a pointer to a prior label boundary.
	query := queryWithQName(70, []byte{0x03, 0x01, 'x', 0x00, 0x00})
	response := testResponseWithAnswerOwnerPointer(query, 13)
	if validDNSMessage(response, true) {
		t.Fatal("expected a compression pointer into question label payload to be rejected")
	}
}

func TestValidDNSResponseRejectsCompressionPointerIntoQuestionTypeFields(t *testing.T) {
	query := queryWithQName(71, []byte{0x01, 'x', 0x00})
	// QTYPE 256 begins with 0x01 0x00, which looks like a complete one-byte
	// name if parsed from the QTYPE offset. It is fixed question metadata,
	// not a valid compression target.
	query[15], query[16] = 0x01, 0x00
	response := testResponseWithAnswerOwnerPointer(query, 15)
	if validDNSMessage(response, true) {
		t.Fatal("expected a compression pointer into QTYPE/QCLASS to be rejected")
	}
}

func TestValidDNSResponseAcceptsCompressionPointerIntoCNAMEData(t *testing.T) {
	query := testQuery(72)
	response := append([]byte(nil), query...)
	response[2], response[3] = 0x81, 0x80
	response[6], response[7] = 0, 2 // Two answer records.
	aliasName := []byte{0x05, 'a', 'l', 'i', 'a', 's', 0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0x03, 'c', 'o', 'm', 0x00}
	// First answer: CNAME with an uncompressed target name in RDATA.
	response = append(response,
		0xc0, 0x0c, // Owner points to the question name.
		0x00, 0x05, // CNAME
		0x00, 0x01, // IN
		0x00, 0x00, 0x00, 0x3c,
		byte(len(aliasName)>>8), byte(len(aliasName)),
	)
	targetOffset := len(response)
	response = append(response, aliasName...)
	// Second answer: the owner points to the valid name in the earlier CNAME
	// RDATA, a field whose RR wire format permits name compression.
	response = append(response,
		byte(0xc0|targetOffset>>8), byte(targetOffset),
		0x00, 0x01, // A
		0x00, 0x01, // IN
		0x00, 0x00, 0x00, 0x3c,
		0x00, 0x04,
		93, 184, 216, 34,
	)
	if !validDNSMessage(response, true) {
		t.Fatal("expected a compression pointer into a prior CNAME target to be accepted")
	}
}

func TestDNSRDataOffsetClassification(t *testing.T) {
	name := []byte{1, 'x', 0}
	twoNames := append(append([]byte(nil), name...), name...)
	soa := append(append([]byte(nil), twoNames...), make([]byte, 20)...)
	preferenceName := append([]byte{0, 10}, name...)
	preferenceTwoNames := append([]byte{0, 10}, twoNames...)
	sigRDATA := append(make([]byte, 18), name...)
	sigRDATA = append(sigRDATA, 0xaa, 0xbb) // Signature bytes remain blocked.
	nxtRDATA := append(append([]byte(nil), name...), 0x40, 0x00)
	srvRDATA := append([]byte{0, 1, 0, 2, 1, 187}, name...)
	naptrRDATA := append([]byte{0, 1, 0, 2, 1, 's', 1, 's', 0}, name...)

	cases := []struct {
		name       string
		rtype      uint16
		rdata      []byte
		nameStarts []int
	}{
		{name: "NS", rtype: dnsTypeNS, rdata: name, nameStarts: []int{0}},
		{name: "MD", rtype: dnsTypeMD, rdata: name, nameStarts: []int{0}},
		{name: "MF", rtype: dnsTypeMF, rdata: name, nameStarts: []int{0}},
		{name: "CNAME", rtype: dnsTypeCNAME, rdata: name, nameStarts: []int{0}},
		{name: "MB", rtype: dnsTypeMB, rdata: name, nameStarts: []int{0}},
		{name: "MG", rtype: dnsTypeMG, rdata: name, nameStarts: []int{0}},
		{name: "MR", rtype: dnsTypeMR, rdata: name, nameStarts: []int{0}},
		{name: "PTR", rtype: dnsTypePTR, rdata: name, nameStarts: []int{0}},
		{name: "SOA", rtype: dnsTypeSOA, rdata: soa, nameStarts: []int{0, len(name)}},
		{name: "MINFO", rtype: dnsTypeMINFO, rdata: twoNames, nameStarts: []int{0, len(name)}},
		{name: "RP", rtype: dnsTypeRP, rdata: twoNames, nameStarts: []int{0, len(name)}},
		{name: "MX", rtype: dnsTypeMX, rdata: preferenceName, nameStarts: []int{2}},
		{name: "AFSDB", rtype: dnsTypeAFSDB, rdata: preferenceName, nameStarts: []int{2}},
		{name: "RT", rtype: dnsTypeRT, rdata: preferenceName, nameStarts: []int{2}},
		{name: "SIG", rtype: dnsTypeSIG, rdata: sigRDATA, nameStarts: []int{18}},
		{name: "NXT", rtype: dnsTypeNXT, rdata: nxtRDATA, nameStarts: []int{0}},
		{name: "SRV legacy target", rtype: dnsTypeSRV, rdata: srvRDATA, nameStarts: []int{6}},
		{name: "NAPTR legacy replacement", rtype: dnsTypeNAPTR, rdata: naptrRDATA, nameStarts: []int{9}},
		{name: "PX", rtype: dnsTypePX, rdata: preferenceTwoNames, nameStarts: []int{2, 2 + len(name)}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flags := make([]uint8, (len(tc.rdata)+3)/4)
			if !markDNSRDataOffsets(tc.rdata, tc.rtype, 0, len(tc.rdata), flags) {
				t.Fatal("valid name-bearing RDATA was rejected")
			}
			for _, start := range tc.nameStarts {
				if got := dnsOffsetState(flags, start); got != dnsOffsetNameBoundary {
					t.Fatalf("offset %d state = %d, want name boundary", start, got)
				}
			}
		})
	}

	for _, tc := range []struct {
		name  string
		rtype uint16
		rdata []byte
	}{
		{name: "TXT", rtype: 16, rdata: []byte{1, 'x', 0}},
		{name: "KX", rtype: dnsTypeKX, rdata: preferenceName},
		{name: "unknown type", rtype: 65000, rdata: []byte{1, 'x', 0}},
	} {
		t.Run(tc.name+" blocked", func(t *testing.T) {
			flags := make([]uint8, (len(tc.rdata)+3)/4)
			if !markDNSRDataOffsets(tc.rdata, tc.rtype, 0, len(tc.rdata), flags) {
				t.Fatal("opaque RDATA should be structurally retained but blocked as a target")
			}
			for offset := range tc.rdata {
				if got := dnsOffsetState(flags, offset); got != dnsOffsetBlocked {
					t.Fatalf("offset %d state = %d, want blocked", offset, got)
				}
			}
		})
	}

	t.Run("KX compressed exchanger rejected", func(t *testing.T) {
		compressed := []byte{0, 10, 0xc0, 0x0c}
		flags := make([]uint8, (len(compressed)+3)/4)
		if markDNSRDataOffsets(compressed, dnsTypeKX, 0, len(compressed), flags) {
			t.Fatal("accepted a compressed KX exchanger even though KX RDATA forbids compression")
		}
	})

	for _, tc := range []struct {
		name  string
		rtype uint16
		rdata []byte
	}{
		{name: "truncated NS", rtype: dnsTypeNS, rdata: []byte{3, 'x'}},
		{name: "truncated SOA", rtype: dnsTypeSOA, rdata: twoNames},
		{name: "truncated MINFO", rtype: dnsTypeMINFO, rdata: name},
		{name: "truncated MX", rtype: dnsTypeMX, rdata: []byte{0, 10}},
		{name: "truncated PX", rtype: dnsTypePX, rdata: preferenceName},
		{name: "truncated SIG", rtype: dnsTypeSIG, rdata: make([]byte, 17)},
		{name: "NXT without bitmap", rtype: dnsTypeNXT, rdata: name},
		{name: "truncated SRV", rtype: dnsTypeSRV, rdata: []byte{0, 1, 0, 2, 1, 187}},
		{name: "NAPTR without replacement", rtype: dnsTypeNAPTR, rdata: []byte{0, 1, 0, 2, 1, 's', 1, 's', 0}},
	} {
		t.Run(tc.name+" rejected", func(t *testing.T) {
			flags := make([]uint8, (len(tc.rdata)+3)/4)
			if markDNSRDataOffsets(tc.rdata, tc.rtype, 0, len(tc.rdata), flags) {
				t.Fatal("accepted truncated or malformed name-bearing RDATA")
			}
		})
	}
}

func TestValidDNSResponseRejectsCompressionPointerIntoTXTCharacterString(t *testing.T) {
	response := append([]byte(nil), testQuery(75)...)
	response[2], response[3] = 0x81, 0x80
	response[6], response[7] = 0, 2 // Two answer records.

	// TXT RDATA is a sequence of character-strings, not a domain name. These
	// bytes form two valid strings but also resemble the standalone name "x.".
	txtRDATA := []byte{1, 'x', 0}
	response = append(response, testResourceRecord(16, txtRDATA)...)
	targetOffset := len(response) - len(txtRDATA)

	// The next A record attempts to use the first TXT character-string as its
	// owner name. A syntactically decodable byte sequence is not a legal target
	// unless the source RR's RDATA field is defined as a compressible name.
	response = append(response,
		byte(0xc0|targetOffset>>8), byte(targetOffset),
		0x00, 0x01, // A
		0x00, 0x01, // IN
		0x00, 0x00, 0x00, 0x3c,
		0x00, 0x04,
		93, 184, 216, 34,
	)
	if validDNSMessage(response, true) {
		t.Fatal("accepted compression pointer into TXT character-string data")
	}
}

func TestValidDNSResponseRejectsCompressionPointerIntoUnknownRData(t *testing.T) {
	response := append([]byte(nil), testQuery(77)...)
	response[2], response[3] = 0x81, 0x80
	response[6], response[7] = 0, 2
	unknownRDATA := []byte{1, 'x', 0}
	response = append(response, testResourceRecord(65000, unknownRDATA)...)
	targetOffset := len(response) - len(unknownRDATA)
	response = append(response,
		byte(0xc0|targetOffset>>8), byte(targetOffset),
		0x00, 0x01, 0x00, 0x01,
		0x00, 0x00, 0x00, 0x3c, 0x00, 0x04,
		93, 184, 216, 34,
	)
	if validDNSMessage(response, true) {
		t.Fatal("accepted compression pointer into unsupported RR RDATA")
	}
}

func TestValidDNSResponseAcceptsCompressionPointerIntoMXExchange(t *testing.T) {
	response := append([]byte(nil), testQuery(76)...)
	response[2], response[3] = 0x81, 0x80
	response[6], response[7] = 0, 2 // Two answer records.

	exchange := []byte{4, 'm', 'a', 'i', 'l', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
	mxRDATA := append([]byte{0x00, 10}, exchange...) // Preference + Exchange.
	firstRRStart := len(response)
	response = append(response, testResourceRecord(dnsTypeMX, mxRDATA)...)
	targetOffset := firstRRStart + 1 + 10 + 2 // Root owner + RR header + preference.

	response = append(response,
		byte(0xc0|targetOffset>>8), byte(targetOffset),
		0x00, 0x01, // A
		0x00, 0x01, // IN
		0x00, 0x00, 0x00, 0x3c,
		0x00, 0x04,
		93, 184, 216, 34,
	)
	if !validDNSMessage(response, true) {
		t.Fatal("rejected compression pointer into the MX Exchange domain-name field")
	}
}

func TestValidDNSResponseRejectsCompressionTargetCrossingKnownMetadata(t *testing.T) {
	for _, tc := range []struct {
		name      string
		labelSize byte
	}{
		{name: "terminator lands in RR header", labelSize: 1},
		{name: "label payload crosses RR header", labelSize: 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := append([]byte(nil), testQuery(74)...)
			response[2], response[3] = 0x81, 0x80
			response[6], response[7] = 0, 3 // Three answer records.

			// First RR: a malformed TXT character-string starts with a label
			// length that could consume bytes from the next RR if treated as a name.
			response = append(response,
				0xc0, 0x0c, // Owner points to the question name.
				0x00, 0x10, // TXT
				0x00, 0x01, // IN
				0x00, 0x00, 0x00, 0x00, // TTL
				0x00, 0x01, // RDLENGTH = 1
				tc.labelSize,
			)
			target := len(response) - 1

			// Second RR: the root owner and fixed TYPE/CLASS bytes are already
			// known non-name structure, not part of the first RR's RDATA name.
			response = append(response,
				0x00,       // Root owner.
				0x00, 0x01, // A
				0x00, 0x01, // IN
				0x00, 0x00, 0x00, 0x00, // TTL
				0x00, 0x00, // Empty RDATA.
			)

			// Third RR: points into the first RR's non-name TXT data. It must
			// not manufacture a name by continuing through the next RR metadata.
			response = append(response,
				byte(0xc0|target>>8), byte(target),
				0x00, 0x01, // A
				0x00, 0x01, // IN
				0x00, 0x00, 0x00, 0x00, // TTL
				0x00, 0x00, // Empty RDATA.
			)

			if validDNSMessage(response, true) {
				t.Fatal("accepted compression target that crosses into parsed RR metadata")
			}
		})
	}
}

func TestValidDNSResponseRejectsCompressionTargetOverlappingPointer(t *testing.T) {
	response := testResponse(testQuery(19))
	// The answer owner pointer begins at offset 29 and targets offset 27,
	// which is the high byte of the question's QCLASS: fixed metadata, not a
	// name. Making that byte look like a four-byte label would also run its
	// payload across the pointer itself. Both faults must be rejected.
	response[27] = 4
	response[28] = 'x'
	response[29] = 0xc0
	response[30] = 0x1b // pointer to offset 27
	if validDNSMessage(response, true) {
		t.Fatal("expected compression target overlapping its pointer to be rejected")
	}
}

func TestValidDNSMessageRejectsCompressedQuestionName(t *testing.T) {
	// A backward pointer inside the question section is invalid: compression
	// is only permitted inside resource records, so the question parser must
	// reject it even when the pointer targets an earlier label.
	qname := []byte{0x01, 'x', 0xc0, 0x0c}
	query := queryWithQName(17, qname)
	if validDNSMessage(query, false) {
		t.Fatal("expected compressed question name to be rejected")
	}
}

func TestValidDNSMessageAcceptsHighBytesInsideQuestionLabel(t *testing.T) {
	// Only label-length octets can introduce compression pointers. Bytes in
	// the label payload are arbitrary DNS name octets, even when >= 0xc0.
	qname := []byte{0x03, 'a', 0xc0, 0xff, 0x00}
	query := queryWithQName(18, qname)
	if !validDNSMessage(query, false) {
		t.Fatal("expected high bytes inside an uncompressed label to be accepted")
	}
}

func TestValidDNSMessageValidatesEDNSOptionFraming(t *testing.T) {
	for name, options := range map[string][]byte{
		"truncated option header": {0x00, 0x01, 0x00},
		"truncated option data":   {0x00, 0x01, 0x00, 0x02, 0xaa},
	} {
		t.Run(name, func(t *testing.T) {
			query := queryWithOPTOptions(42, options)
			if validDNSMessage(query, false) {
				t.Fatal("expected malformed EDNS option framing to be rejected")
			}
		})
	}

	validOptions := []byte{0x00, 0x01, 0x00, 0x02, 0xaa, 0xbb}
	if !validDNSMessage(queryWithOPTOptions(43, validOptions), false) {
		t.Fatal("expected a well-formed EDNS option to be accepted")
	}
}

func TestValidDNSResponseRejectsMalformedEDNSOptionFraming(t *testing.T) {
	response := testResponse(testQuery(44))
	response[11] = 1 // ARCOUNT = 1; append a final OPT record.
	response = append(response, []byte{
		0x00,       // root owner name
		0x00, 0x29, // OPT (41)
		0x10, 0x00, // UDP payload size
		0x00, 0x00, 0x00, 0x00, // extended RCODE, version, flags
		0x00, 0x03, // RDLENGTH = 3, too short for an option header
		0x00, 0x01, 0x00,
	}...)
	if validDNSMessage(response, true) {
		t.Fatal("expected malformed upstream EDNS option framing to be rejected")
	}
}

func TestValidDNSMessageRejectsMultipleQuestions(t *testing.T) {
	query := testQuery(12)
	query[5] = 0x02
	if validDNSMessage(query, false) {
		t.Fatal("expected multiple questions to be rejected")
	}
}

func TestValidDNSMessageRejectsAnswerRecordsInQuery(t *testing.T) {
	query := testQuery(20)
	query[6] = 0x00
	query[7] = 0x01 // ANCOUNT = 1 must never appear in a query
	if validDNSMessage(query, false) {
		t.Fatal("expected query with answer records to be rejected")
	}
}

func TestValidDNSMessageRejectsAuthorityRecordsInQuery(t *testing.T) {
	query := testQuery(21)
	query[8] = 0x00
	query[9] = 0x01 // NSCOUNT = 1 must never appear in a query
	if validDNSMessage(query, false) {
		t.Fatal("expected query with authority records to be rejected")
	}
}

func TestValidDNSMessageAcceptsOPTAdditionalInQuery(t *testing.T) {
	query := queryWithAdditional(22, dnsTypeOPT)
	if !validDNSMessage(query, false) {
		t.Fatal("expected query with EDNS OPT additional record to validate")
	}
}

func TestValidDNSMessageRejectsNonOPTAdditionalInQuery(t *testing.T) {
	query := queryWithAdditional(23, 1) // A record in the additional section
	if validDNSMessage(query, false) {
		t.Fatal("expected query with non-OPT additional record to be rejected")
	}
}

func TestValidDNSMessageRejectsTSIGAndSIG0ClientQueries(t *testing.T) {
	// These records have complete wire framing and the standard Additional
	// placement, but this gateway intentionally does not authenticate them.
	// Owner "key.", class ANY, TTL 0, and the shared valid TSIG RDATA.
	tsigRR := testTSIGRecord([]byte{0x03, 'k', 'e', 'y', 0}, testTSIGRDATA(), 255, 0)

	// SIG(0): Type Covered = 0, algorithm, labels, original TTL, expiration,
	// inception, key tag, signer name (root), and one signature octet.
	sig0RDATA := []byte{
		0, 0, // Type Covered = 0 identifies SIG(0)
		1, 0, // algorithm and labels
		0, 0, 0, 0, // original TTL
		0, 0, 0, 1, // expiration
		0, 0, 0, 1, // inception
		0, 1, // key tag
		0,    // signer name = root
		0xaa, // signature
	}
	sig0RR := []byte{
		0,          // owner name = root
		0x00, 0x18, // SIG
		0x00, 0xff, // ANY class
		0, 0, 0, 0, // TTL = 0
		byte(len(sig0RDATA) >> 8), byte(len(sig0RDATA)),
	}
	sig0RR = append(sig0RR, sig0RDATA...)

	for name, rr := range map[string][]byte{
		"TSIG":   tsigRR,
		"SIG(0)": sig0RR,
	} {
		t.Run(name, func(t *testing.T) {
			query := testQuery(52)
			query[11] = 1 // ARCOUNT = 1
			query = append(query, rr...)
			if validDNSMessage(query, false) {
				t.Fatalf("expected %s-signed client query to be rejected by the unsigned-query profile", name)
			}
		})
	}
}

func TestValidDNSMessageRejectsDuplicateOPTRecords(t *testing.T) {
	query := queryWithAdditional(24, dnsTypeOPT)
	query[10], query[11] = 0, 2 // ARCOUNT = 2
	query = append(query, []byte{
		0x00,       // root owner name
		0x00, 0x29, // OPT (41)
		0x10, 0x00, // UDP payload size
		0x00, 0x00, 0x00, 0x00, // extended RCODE, version, flags
		0x00, 0x00, // empty RDATA
	}...)
	if validDNSMessage(query, false) {
		t.Fatal("expected duplicate OPT records to be rejected")
	}
}

func TestValidDNSResponseRejectsOPTOutsideAdditionalSection(t *testing.T) {
	response := testResponse(testQuery(27))
	response[7] = 2 // ANCOUNT = 2, placing the appended OPT in the answer section.
	response = append(response, []byte{
		0x00,       // root owner name
		0x00, 0x29, // OPT (41)
		0x10, 0x00, // UDP payload size
		0x00, 0x00, 0x00, 0x00, // extended RCODE, version, flags
		0x00, 0x00, // empty RDATA
	}...)
	if validDNSMessage(response, true) {
		t.Fatal("expected OPT outside the additional section to be rejected")
	}
}

func TestValidDNSResponseAcceptsOPTBeforeOtherAdditionalRecord(t *testing.T) {
	response := testResponse(testQuery(28))
	response[10], response[11] = 0, 2 // ARCOUNT = 2: OPT followed by an A record.
	response = append(response, []byte{
		0x00,       // root owner name
		0x00, 0x29, // OPT (41)
		0x10, 0x00, // UDP payload size
		0x00, 0x00, 0x00, 0x00, // extended RCODE, version, flags
		0x00, 0x00, // empty RDATA
		0x00,       // root owner name
		0x00, 0x01, // A
		0x00, 0x01, // IN
		0x00, 0x00, 0x00, 0x3c, // TTL
		0x00, 0x00, // empty RDATA
	}...)
	if !validDNSMessage(response, true) {
		t.Fatal("expected OPT before another additional record to be accepted")
	}
}

func TestValidDNSResponseRejectsDuplicateOPTRecords(t *testing.T) {
	response := testResponse(testQuery(29))
	response[10], response[11] = 0, 2 // ARCOUNT = 2: duplicate OPT records.
	opt := []byte{
		0x00,       // root owner name
		0x00, 0x29, // OPT (41)
		0x10, 0x00, // UDP payload size
		0x00, 0x00, 0x00, 0x00, // extended RCODE, version, flags
		0x00, 0x00, // empty RDATA
	}
	response = append(response, opt...)
	response = append(response, opt...)
	if validDNSMessage(response, true) {
		t.Fatal("expected duplicate OPT records to be rejected")
	}
}

func TestValidDNSResponseValidatesTSIGStructure(t *testing.T) {
	query := testQuery(33)
	buildResponse := func(record []byte) []byte {
		response := testResponse(query)
		response[10], response[11] = 0, 1 // One Additional record.
		return append(response, record...)
	}

	valid := validTestTSIGRecord()
	if !validDNSMessage(buildResponse(valid), true) {
		t.Fatal("expected a structurally valid final TSIG record to be accepted")
	}
	compressedOwner := testTSIGRecord([]byte{0xc0, 0x0c}, testTSIGRDATA(), 255, 0)
	if !validDNSMessage(buildResponse(compressedOwner), true) {
		t.Fatal("expected a TSIG owner name with a valid prior compression target to be accepted")
	}

	owner := []byte{3, 'k', 'e', 'y', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0}
	validRDATA := testTSIGRDATA()
	algorithmEnd, ok := dnsNameEndUncompressed(validRDATA, 0)
	if !ok {
		t.Fatal("test TSIG algorithm name should be valid")
	}

	badMacLength := append([]byte(nil), validRDATA...)
	badMacLength[algorithmEnd+8], badMacLength[algorithmEnd+9] = 0xff, 0xff
	badOtherLength := append([]byte(nil), validRDATA...)
	badOtherLength = append(badOtherLength, 0xaa)
	compressedAlgorithm := append([]byte{0xc0, 0x0c}, make([]byte, 16)...)

	tests := []struct {
		name   string
		record []byte
	}{
		{name: "empty RDATA", record: testTSIGRecord(owner, nil, 255, 0)},
		{name: "truncated mandatory fields", record: testTSIGRecord(owner, validRDATA[:len(validRDATA)-1], 255, 0)},
		{name: "compressed algorithm name", record: testTSIGRecord(owner, compressedAlgorithm, 255, 0)},
		{name: "MAC length exceeds remaining RDATA", record: testTSIGRecord(owner, badMacLength, 255, 0)},
		{name: "Other Len mismatch", record: testTSIGRecord(owner, badOtherLength, 255, 0)},
		{name: "CLASS is not ANY", record: testTSIGRecord(owner, validRDATA, 1, 0)},
		{name: "TTL is not zero", record: testTSIGRecord(owner, validRDATA, 255, 1)},
		{name: "root algorithm name", record: testTSIGRecord(owner, append([]byte{0}, validRDATA[algorithmEnd:]...), 255, 0)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if validDNSMessage(buildResponse(tc.record), true) {
				t.Fatal("accepted malformed TSIG record")
			}
		})
	}
}

func TestValidDNSResponseRequiresTSIGAndSIG0LastInAdditional(t *testing.T) {
	opt := testResourceRecord(dnsTypeOPT, nil)
	tsig := validTestTSIGRecord()
	sig0 := testResourceRecord(dnsTypeSIG, testSIGRDATA(0))
	other := testResourceRecord(1, nil)

	tests := []struct {
		name       string
		records    [][]byte
		answerTSIG bool
		wantValid  bool
	}{
		{
			name:      "OPT may precede final TSIG",
			records:   [][]byte{opt, tsig},
			wantValid: true,
		},
		{
			name:      "TSIG may not precede another additional record",
			records:   [][]byte{tsig, opt},
			wantValid: false,
		},
		{
			name:       "TSIG may not appear in Answer",
			records:    [][]byte{tsig},
			answerTSIG: true,
			wantValid:  false,
		},
		{
			name:      "OPT may precede final SIG(0)",
			records:   [][]byte{opt, sig0},
			wantValid: true,
		},
		{
			name:      "SIG(0) may not precede another additional record",
			records:   [][]byte{sig0, opt},
			wantValid: false,
		},
		{
			name:      "ordinary SIG may precede another additional record",
			records:   [][]byte{testResourceRecord(dnsTypeSIG, testSIGRDATA(1)), other},
			wantValid: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			response := testResponse(testQuery(30))
			if tc.answerTSIG {
				response[7]++ // Add the TSIG record to the Answer section.
			} else {
				response[10] = byte(len(tc.records) >> 8)
				response[11] = byte(len(tc.records))
			}
			for _, rr := range tc.records {
				response = append(response, rr...)
			}
			if got := validDNSMessage(response, true); got != tc.wantValid {
				t.Fatalf("validDNSMessage = %t, want %t", got, tc.wantValid)
			}
		})
	}
}

func TestValidDNSMessageRejectsNonRootOPTName(t *testing.T) {
	query := testQuery(25)
	query[11] = 1 // ARCOUNT = 1
	query = append(query, []byte{
		0x01, 'x', 0x00, // non-root owner name
		0x00, 0x29, // OPT (41)
		0x10, 0x00, // UDP payload size
		0x00, 0x00, 0x00, 0x00, // extended RCODE, version, flags
		0x00, 0x00, // empty RDATA
	}...)
	if validDNSMessage(query, false) {
		t.Fatal("expected OPT with a non-root owner name to be rejected")
	}
}

func TestValidateDoHPath(t *testing.T) {
	for _, ok := range []string{"/dns-query", "/doh", "/a/b", "/doh/"} {
		if err := validateDoHPath(ok); err != nil {
			t.Fatalf("validateDoHPath(%q) = %v, want nil", ok, err)
		}
	}
	for _, bad := range []string{
		"",
		"dns-query",
		"/",
		"/health",
		"/doh//",
		"/doh/./",
		"/doh/../doh",
		"/doh?dns=",
		"/doh#fragment",
		"//doh",
		"/doh%2Fx",
	} {
		if err := validateDoHPath(bad); err == nil {
			t.Fatalf("validateDoHPath(%q) = nil, want error", bad)
		}
	}
}

func TestValidDNSMessageAcceptsMaximumRecordCount(t *testing.T) {
	response := testResponse(testQuery(13))
	count := uint16(maxDNSRecords)
	response[6] = byte(count >> 8)
	response[7] = byte(count)
	record := []byte{
		0x00,       // root owner name
		0x00, 0x01, // A
		0x00, 0x01, // IN
		0x00, 0x00, 0x00, 0x3c, // TTL
		0x00, 0x00, // zero-length RDATA
	}
	for i := 1; i < maxDNSRecords; i++ {
		response = append(response, record...)
	}
	if !validDNSMessage(response, true) {
		t.Fatal("expected exactly 4096 records to validate")
	}
}

func TestValidDNSMessageRejectsExcessiveRecordCount(t *testing.T) {
	response := testResponse(testQuery(13))
	count := uint16(maxDNSRecords + 1)
	response[6] = byte(count >> 8)
	response[7] = byte(count)
	if validDNSMessage(response, true) {
		t.Fatal("expected excessive record count to be rejected")
	}
}

func TestDoHRejectsAdvertisedOversizedPOST(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	s.maxBody = 64
	body := &trackingBody{}
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, nil)
	req.Body = body
	req.Header.Set("Content-Type", "application/dns-message")
	req.ContentLength = 65
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
	if body.read {
		t.Fatal("oversized request body was read despite Content-Length")
	}
}

func TestHealthAndRootJSONBodies(t *testing.T) {
	// The key order is part of the wire format; these bodies must not change
	// shape when the responses are encoded from structs.
	s := newTestGateway("http://127.0.0.1:1/dns-query")
	s.rateDesc = rateDescription(99, 60)

	rec := httptest.NewRecorder()
	s.root(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if got, want := rec.Body.String(), `{"endpoint":"/dns-query","rateLimit":"99 requests/60s per client (IPv4 address or IPv6 /64)","service":"minimal-hagezi-doh"}`+"\n"; got != want {
		t.Fatalf("root body = %q, want %q", got, want)
	}

	rec = httptest.NewRecorder()
	s.health(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("health status = %d, want 503 for an unreachable upstream", rec.Code)
	}
	if want, got := `{"service":"minimal-hagezi-doh","status":"starting","uptime":"`, rec.Body.String(); !strings.HasPrefix(got, want) {
		t.Fatalf("health body = %q, want prefix %q", got, want)
	}
}

func TestHealthcheckURLUsesGatewayPortFallback(t *testing.T) {
	for value, want := range map[string]string{
		"9090":   "9090",
		" 9091 ": "9091",
		"":       "8080",
	} {
		t.Setenv("PORT", value)
		if got, wantURL := healthcheckURL(), "http://127.0.0.1:"+want+"/health"; got != wantURL {
			t.Fatalf("PORT=%q: healthcheckURL() = %q, want %q", value, got, wantURL)
		}
	}
}

func TestRunHealthcheckDoesNotFollowRedirects(t *testing.T) {
	targetHits := make(chan struct{}, 1)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer origin.Close()

	if got := runHealthcheck(origin.URL); got != 1 {
		t.Fatalf("redirect response: runHealthcheck = %d, want 1", got)
	}
	select {
	case <-targetHits:
		t.Fatal("health check followed a redirect to another service")
	default:
	}
}

func TestRunHealthcheckExitCodes(t *testing.T) {
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_, _ = io.WriteString(w, `{"service":"minimal-hagezi-doh","status":"ok","uptime":"1s"}`)
	}))
	defer ok.Close()
	if got := runHealthcheck(ok.URL + "/health"); got != 0 {
		t.Fatalf("healthy gateway: runHealthcheck = %d, want 0", got)
	}

	starting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer starting.Close()
	if got := runHealthcheck(starting.URL + "/health"); got != 1 {
		t.Fatalf("503 response: runHealthcheck = %d, want 1", got)
	}

	if got := runHealthcheck("http://127.0.0.1:1/health"); got != 1 {
		t.Fatalf("refused connection: runHealthcheck = %d, want 1", got)
	}
}

func TestRunHealthcheckRejectsUnrelatedOrInvalid200Responses(t *testing.T) {
	for name, body := range map[string]string{
		"plain text":       "ok",
		"wrong service":    `{"service":"other-service","status":"ok","uptime":"1s"}`,
		"starting service": `{"service":"minimal-hagezi-doh","status":"starting","uptime":"1s"}`,
		"malformed JSON":   `{"service":"minimal-hagezi-doh","status":"ok"`,
		"trailing JSON":    `{"service":"minimal-hagezi-doh","status":"ok","uptime":"1s"}{}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, body)
			}))
			defer server.Close()
			if got := runHealthcheck(server.URL); got != 1 {
				t.Fatalf("runHealthcheck = %d, want 1 for %s", got, name)
			}
		})
	}
}

func TestRunHealthcheckRejectsOversized200Response(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			f.Flush() // force an unknown-length, chunked response
		}
		_, _ = io.WriteString(w, `{"service":"minimal-hagezi-doh","status":"ok","uptime":"1s"}`+strings.Repeat(" ", maxHealthcheckBodyBytes))
	}))
	defer server.Close()
	if got := runHealthcheck(server.URL); got != 1 {
		t.Fatalf("oversized response: runHealthcheck = %d, want 1", got)
	}
}

func TestRunHealthcheckRejectsOversizedResponseHeaders(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Oversized", strings.Repeat("x", defaultMaxHeaderBytes))
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"service":"minimal-hagezi-doh","status":"ok","uptime":"1s"}`)
	}))
	defer server.Close()

	if got := runHealthcheck(server.URL); got != 1 {
		t.Fatalf("oversized response headers: runHealthcheck = %d, want 1", got)
	}
}

func TestRateLimiterAllocatesShardMapsLazily(t *testing.T) {
	r := newRateLimiter(1, 60, 256)
	for i := range r.shards {
		if r.shards[i].m != nil {
			t.Fatalf("shard %d map allocated before first request", i)
		}
	}

	ip := netip.MustParseAddr("192.0.2.11")
	if r.allow(ip) != rateAllowed {
		t.Fatal("first request should be allowed")
	}
	used := 0
	for i := range r.shards {
		if r.shards[i].m != nil {
			used++
		}
	}
	if used != 1 {
		t.Fatalf("allocated shard maps = %d, want 1", used)
	}
}

func TestRateLimiterTracksGlobalCapacityAcrossShards(t *testing.T) {
	r := newRateLimiter(1, 60, 65)
	if got, want := r.entries.Load(), int64(0); got != want {
		t.Fatalf("initial entries = %d, want %d", got, want)
	}
	for i := 1; i <= 65; i++ {
		ip := netip.AddrFrom4([4]byte{198, 18, byte(i / 256), byte(i % 256)})
		if r.allow(ip) != rateAllowed {
			t.Fatalf("client %d was rejected before global capacity was reached", i)
		}
	}
	if got := r.entries.Load(); got != 65 {
		t.Fatalf("entries = %d, want 65", got)
	}
	if r.allow(netip.MustParseAddr("203.0.113.254")) == rateAllowed {
		t.Fatal("client beyond global capacity should be rejected")
	}
}

func TestRateLimiterDoesNotAllocateShardMapAtCapacity(t *testing.T) {
	r := newRateLimiter(99, 60, 64)
	for i := 1; i <= 64; i++ {
		ip := netip.AddrFrom4([4]byte{198, 18, byte(i / 256), byte(i)})
		if got := r.allow(ip); got != rateAllowed {
			t.Fatalf("client %d decision = %v, want rateAllowed", i, got)
		}
	}

	// Select a candidate mapped to a shard that has not needed a map yet.
	// Since the global capacity is full, this identity must be rejected
	// without allocating that otherwise-unused map.
	var candidate netip.Addr
	for i := 1; i < 256; i++ {
		ip := netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})
		idx := int(addrHash(ip) % shardCount)
		if r.shards[idx].m == nil {
			candidate = ip
			break
		}
	}
	if !candidate.IsValid() {
		t.Fatal("failed to find an unused shard")
	}

	idx := int(addrHash(candidate) % shardCount)
	if got := r.allow(candidate); got != rateCapacityReached {
		t.Fatalf("decision = %v, want rateCapacityReached", got)
	}
	if r.shards[idx].m != nil {
		t.Fatalf("shard %d map allocated for a rejected client", idx)
	}
	if got := r.entries.Load(); got != 64 {
		t.Fatalf("entries = %d, want 64", got)
	}
}

func TestPortConfigurationFallsBackForInvalidValues(t *testing.T) {
	for _, value := range []string{"not-a-port", "0", "65536", "-1", "+8080", "+0"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("PORT", value)
			if got := getenvInt("PORT", defaultPort, 1, 65535); got != defaultPort {
				t.Fatalf("PORT=%q resolved to %d, want default %d", value, got, defaultPort)
			}
		})
	}
	t.Setenv("PORT", "9090")
	if got := getenvInt("PORT", defaultPort, 1, 65535); got != 9090 {
		t.Fatalf("valid PORT resolved to %d, want 9090", got)
	}
}

func TestGetenvBoolUsesFallbackForInvalidValue(t *testing.T) {
	t.Setenv("BOOL_TEST", "invalid")
	if got := getenvBool("BOOL_TEST", true); !got {
		t.Fatal("invalid boolean value should use true fallback")
	}

	for _, value := range []string{"0", "false", "no", "off"} {
		t.Setenv("BOOL_TEST", value)
		if got := getenvBool("BOOL_TEST", true); got {
			t.Fatalf("%q should parse as false", value)
		}
	}

	for _, value := range []string{"1", "true", "yes", "on"} {
		t.Setenv("BOOL_TEST", value)
		if got := getenvBool("BOOL_TEST", false); !got {
			t.Fatalf("%q should parse as true", value)
		}
	}
}

func TestParseClientIPCanonicalizesMappedIPv4(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	r.RemoteAddr = "127.0.0.1:8080"
	r.Header.Set("X-Forwarded-For", "::ffff:192.0.2.1")
	got := parseClientIP(r, true)
	want := netip.MustParseAddr("192.0.2.1")
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestRateLimiterSharedShardDoesNotReduceGlobalCapacity(t *testing.T) {
	r := newRateLimiter(99, 60, 64)
	var first, second netip.Addr
	seen := make(map[uint64]netip.Addr)
	for i := 1; i < 256; i++ {
		ip := netip.AddrFrom4([4]byte{192, 0, 2, byte(i)})
		idx := addrHash(ip) % shardCount
		if prior, ok := seen[idx]; ok {
			first, second = prior, ip
			break
		}
		seen[idx] = ip
	}
	if !first.IsValid() || !second.IsValid() {
		t.Fatal("failed to find two client IPs sharing a rate-limit shard")
	}
	if r.allow(first) != rateAllowed || r.allow(second) != rateAllowed {
		t.Fatal("clients sharing a shard should both be admitted while global capacity remains")
	}
	if got := r.entries.Load(); got != 2 {
		t.Fatalf("entries=%d; want 2", got)
	}
}

func TestRateLimiterLogicalClockClampsOutOfOrderSamples(t *testing.T) {
	r := newRateLimiter(2, 60, 64)
	startWall := r.clockStart.UnixNano()
	second := int64(time.Second)

	// Model a goroutine delayed after sampling an earlier monotonic timestamp:
	// a different shard observes the later sample first, then the stale sample
	// reaches logicalUnixSecondsAt.
	later := r.logicalUnixSecondsAt(startWall+11*second, 11*second)
	earlier := r.logicalUnixSecondsAt(startWall+10*second, 10*second)
	if earlier != later {
		t.Fatalf("stale sample moved logical time backward: earlier=%d later=%d", earlier, later)
	}
}

func TestRateLimiterLogicalClockNeverMovesBackwardAndAdvancesDuringRollback(t *testing.T) {
	r := newRateLimiter(2, 60, 64)
	startWall := r.clockStart.UnixNano()
	second := int64(time.Second)
	base := r.logicalUnixSecondsAt(startWall, 0)

	if got, want := r.logicalUnixSecondsAt(startWall+10*second, 10*second), base+10; got != want {
		t.Fatalf("normal clock progression = %d, want %d", got, want)
	}
	if got, want := r.logicalUnixSecondsAt(startWall+100*second, 10*second), base+100; got != want {
		t.Fatalf("forward clock step = %d, want %d", got, want)
	}
	// The wall clock is corrected backwards, but the logical clock keeps
	// advancing with monotonic elapsed time rather than freezing at the peak.
	if got, want := r.logicalUnixSecondsAt(startWall+15*second, 15*second), base+105; got != want {
		t.Fatalf("backwards clock projection = %d, want %d", got, want)
	}
	if got, want := r.logicalUnixSecondsAt(startWall+16*second, 16*second), base+106; got != want {
		t.Fatalf("logical clock stopped advancing after rollback: got %d, want %d", got, want)
	}
}

func TestRateLimiterConcurrentRequestsRespectPerClientQuota(t *testing.T) {
	const (
		limit    = 7
		requests = 128
	)
	r := newRateLimiter(limit, 60, 64)
	ip := netip.MustParseAddr("192.0.2.41")
	start := make(chan struct{})
	results := make(chan rateLimitResult, requests)
	var wg sync.WaitGroup

	for i := 0; i < requests; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			results <- r.allow(ip)
		}()
	}
	close(start)
	wg.Wait()
	close(results)

	var allowed, exceeded int
	for result := range results {
		switch result {
		case rateAllowed:
			allowed++
		case rateExceeded:
			exceeded++
		default:
			t.Fatalf("unexpected rate-limit result: %v", result)
		}
	}
	if allowed != limit || exceeded != requests-limit {
		t.Fatalf("concurrent requests: allowed=%d exceeded=%d; want %d and %d", allowed, exceeded, limit, requests-limit)
	}
	if got := r.entries.Load(); got != 1 {
		t.Fatalf("tracked entries = %d, want exactly one client entry", got)
	}
}

func TestRateLimiterCleanupDoesNotReopenQuotaAfterClockStepBackward(t *testing.T) {
	r := newRateLimiter(1, 60, 64)
	ip := netip.MustParseAddr("192.0.2.40")
	sh := &r.shards[int(addrHash(ip)%shardCount)]
	now := time.Now()
	elapsed := now.Sub(r.clockStart).Nanoseconds()
	currentLogical := r.logicalUnixSecondsAt(now.UnixNano(), elapsed)
	oldWindow := currentLogical / r.windowSec
	sh.m = map[netip.Addr]rateEntry{ip: {window: oldWindow, count: 1}}
	r.entries.Store(1)

	// Simulate a forward wall-clock step that crosses two windows. Cleanup
	// must use that logical time; a backwards correction immediately after the
	// sweep must not reopen the exhausted client's quota.
	futureWindow := oldWindow + 2
	futureWall := int64(futureWindow*r.windowSec) * int64(time.Second)
	if got := r.logicalUnixSecondsAt(futureWall, elapsed); got/r.windowSec != futureWindow {
		t.Fatalf("logical window after forward step = %d, want %d", got/r.windowSec, futureWindow)
	}
	r.cleanup()
	if got := r.entries.Load(); got != 0 {
		t.Fatalf("entries after cleanup = %d, want expired entry reclaimed", got)
	}
	if got := r.logicalUnixSecondsAt(now.UnixNano(), elapsed); got/r.windowSec != futureWindow {
		t.Fatalf("logical window after backwards correction = %d, want %d", got/r.windowSec, futureWindow)
	}

	if got := r.allow(ip); got != rateAllowed {
		t.Fatalf("first request in the new logical window = %v, want rateAllowed", got)
	}
	if got := r.allow(ip); got != rateExceeded {
		t.Fatalf("second request after the backwards step = %v, want rateExceeded", got)
	}
}

func TestRateLimiterCleanupKeepsFutureWindowEntries(t *testing.T) {
	r := newRateLimiter(5, 60, 64)
	ip := netip.MustParseAddr("192.0.2.31")
	if r.allow(ip) != rateAllowed {
		t.Fatal("first request should be allowed")
	}
	sh := &r.shards[int(addrHash(ip)%shardCount)]
	entry := sh.m[ip]
	entry.window++ // pretend the clock jumped backwards after the entry was stored
	sh.m[ip] = entry
	r.cleanup()
	if got := len(sh.m); got != 1 {
		t.Fatalf("future-window entries removed by cleanup = %d, want 1", got)
	}
	if got := r.entries.Load(); got != 1 {
		t.Fatalf("entries after cleanup = %d, want 1", got)
	}
}

func TestRateLimiterCleanupReleasesGlobalCapacityAndEmptyShardMap(t *testing.T) {
	r := newRateLimiter(1, 60, 64)
	ip := netip.MustParseAddr("192.0.2.30")
	idx := int(addrHash(ip) % shardCount)
	r.shards[idx].m = map[netip.Addr]rateEntry{ip: {window: 0, count: 1}}
	r.entries.Store(1)
	r.cleanup()
	if got := r.entries.Load(); got != 0 {
		t.Fatalf("entries after cleanup=%d; want 0", got)
	}
	if r.shards[idx].m != nil {
		t.Fatal("empty shard map should be released after cleanup")
	}
	if r.allow(ip) != rateAllowed {
		t.Fatal("client should be admitted after stale capacity is reclaimed")
	}
}

func TestRateLimiterEnforcesPerClientLimit(t *testing.T) {
	r := newRateLimiter(2, 60, 64)
	ip := netip.MustParseAddr("192.0.2.10")
	if r.allow(ip) != rateAllowed || r.allow(ip) != rateAllowed {
		t.Fatal("first two requests should be allowed")
	}
	if r.allow(ip) == rateAllowed {
		t.Fatal("third request should be rejected")
	}
}

func TestRateLimiterGroupsIPv6By64(t *testing.T) {
	r := newRateLimiter(1, 60, 6400)
	a := netip.MustParseAddr("2001:db8:1:2::1")
	sameNet := netip.MustParseAddr("2001:db8:1:2:ffff::9")
	otherNet := netip.MustParseAddr("2001:db8:1:3::1")
	if r.allow(a) != rateAllowed {
		t.Fatal("first request should be allowed")
	}
	if r.allow(sameNet) == rateAllowed {
		t.Fatal("another address in the same /64 must share the quota")
	}
	if r.allow(otherNet) != rateAllowed {
		t.Fatal("an address in a different /64 must have its own quota")
	}
}

func TestDoHPostNormalizesUpstreamToPOST(t *testing.T) {
	query := testQuery(2)
	response := testResponse(query)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("upstream method = %s, want POST", r.Method)
		}
		body, _ := io.ReadAll(r.Body)
		if string(body) != string(query) {
			t.Errorf("upstream body does not match query")
		}
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(response)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Content-Type"); got != "application/dns-message" {
		t.Fatalf("content type = %q", got)
	}
	if got := rec.Header().Get("Content-Length"); got != "45" {
		t.Fatalf("content length = %q, want 45", got)
	}
	if rec.Body.String() != string(response) {
		t.Fatalf("response body mismatch")
	}
}

func TestDoHRejectsDuplicateGETDNSParameters(t *testing.T) {
	query := testQuery(30)
	encoded := base64.RawURLEncoding.EncodeToString(query)
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	req := httptest.NewRequest(http.MethodGet, defaultDoHPath+"?dns="+encoded+"&dns="+encoded, nil)
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestDoHRejectsOversizedRawQueryBeforeParsing(t *testing.T) {
	// A long raw query without parameter separators is rejected with 414
	// before parsing. Without the fast-fail it would parse as one giant
	// valueless parameter and then fail as a 400 because it has no dns value.
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	long := strings.Repeat("a", defaultMaxGetQuerySize+len("dns=")+1)
	req := httptest.NewRequest(http.MethodGet, defaultDoHPath+"?"+long, nil)
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusRequestURITooLong {
		t.Fatalf("status = %d, want 414", rec.Code)
	}
}

func TestDoHOversizedSemicolonQueryUsesFastFail(t *testing.T) {
	// A semicolon is not a tolerated separator: url.ParseQuery rejects query
	// settings containing one, so an oversized separator-free query must hit
	// the 414 fast-fail instead of being parsed into a 400 first.
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	long := strings.Repeat("a", defaultMaxGetQuerySize+len("dns=")+1) + ";"
	req := httptest.NewRequest(http.MethodGet, defaultDoHPath+"?"+long, nil)
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusRequestURITooLong {
		t.Fatalf("status = %d, want 414", rec.Code)
	}
}

func TestReadDNSQueryAcceptsValidDNSWithExtraParametersPastFastFailThreshold(t *testing.T) {
	query := testQuery(36)
	encoded := base64.RawURLEncoding.EncodeToString(query)
	rawQuery := "dns=" + encoded + "&extra=" + strings.Repeat("x", defaultMaxGetQuerySize+1)
	if len(rawQuery) <= defaultMaxGetQuerySize+len("dns=") {
		t.Fatal("test query must exceed the oversized-query fast-fail threshold")
	}
	req := httptest.NewRequest(http.MethodGet, defaultDoHPath+"?"+rawQuery, nil)
	got, _, status, bodyConsumed := readDNSQuery(req, defaultMaxBodyBytes)
	if status != 0 {
		t.Fatalf("status = %d, want success for a valid dns parameter with an extra parameter", status)
	}
	if bodyConsumed {
		t.Fatal("GET parsing must not report a consumed POST body")
	}
	if !bytes.Equal(got, query) {
		t.Fatal("decoded DNS query does not match the original message")
	}
}

func TestDoHRejectsMalformedGETQueryString(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	req := httptest.NewRequest(http.MethodGet, defaultDoHPath+"?dns=%zz", nil)
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestReadDNSQueryRejectsBase64URLLineBreaks(t *testing.T) {
	encoded := base64.RawURLEncoding.EncodeToString(testQuery(35))
	mid := len(encoded) / 2
	req := httptest.NewRequest(http.MethodGet, defaultDoHPath+"?dns="+encoded[:mid]+"%0A"+encoded[mid:], nil)
	if _, _, status, _ := readDNSQuery(req, defaultMaxBodyBytes); status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for a line break inside the base64url value", status)
	}
}

func TestReadDNSQueryRejectsNonCanonicalBase64URL(t *testing.T) {
	// The two spellings differ only in the final character. Its low two bits
	// are unused padding: the canonical form sets them to zero, the alternate
	// sets them to one. The lenient decoder maps both to the same message.
	canonical := "EgEBAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE"
	alternate := "EgEBAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAF"
	query := testQuery(1)

	if got, err := base64.RawURLEncoding.DecodeString(alternate); err != nil || !bytes.Equal(got, query) {
		t.Fatalf("premise failed: lenient decoder of alternate = (%x, %v), want the query bytes", got, err)
	}
	req := httptest.NewRequest(http.MethodGet, defaultDoHPath+"?dns="+canonical, nil)
	got, _, status, _ := readDNSQuery(req, defaultMaxBodyBytes)
	if status != 0 || !bytes.Equal(got, query) {
		t.Fatalf("canonical spelling: status = %d, want accepted", status)
	}

	req = httptest.NewRequest(http.MethodGet, defaultDoHPath+"?dns="+alternate, nil)
	if _, _, status, _ := readDNSQuery(req, defaultMaxBodyBytes); status != http.StatusBadRequest {
		t.Fatalf("non-canonical spelling: status = %d, want 400", status)
	}
}

func TestDoHGetIsDecodedAndForwardedAsPOST(t *testing.T) {
	query := testQuery(3)
	response := testResponse(query)
	var gotBody []byte
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("upstream method = %s, want POST", r.Method)
		}
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(response)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	encoded := base64.RawURLEncoding.EncodeToString(query)
	req := httptest.NewRequest(http.MethodGet, defaultDoHPath+"?dns="+url.QueryEscape(encoded), nil)
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if string(gotBody) != string(query) {
		t.Fatal("GET query was not forwarded as decoded DNS wire data")
	}
}

func TestDoHReleasesConcurrencySlotOnBadRequest(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader("not-dns"))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if got := len(s.sem); got != 0 {
		t.Fatalf("semaphore occupancy = %d, want 0 after request", got)
	}
}

func TestDoHConcurrencyGateRejectsBeforeReadingBody(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	for i := 0; i < cap(s.sem); i++ {
		s.sem <- struct{}{}
	}
	body := &trackingBody{}
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, nil)
	req.Body = body
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d; want 503", rec.Code)
	}
	if body.read {
		t.Fatal("request body was read while concurrency gate was full")
	}
}

func TestDoHPreAdmissionRejectionsKeepPOSTReadDeadline(t *testing.T) {
	tests := []struct {
		name   string
		status int
		setup  func(*testing.T, *server, *http.Request)
	}{
		{
			name:   "concurrency limit",
			status: http.StatusServiceUnavailable,
			setup: func(_ *testing.T, s *server, _ *http.Request) {
				for i := 0; i < cap(s.sem); i++ {
					s.sem <- struct{}{}
				}
			},
		},
		{
			name:   "rate limit",
			status: http.StatusTooManyRequests,
			setup: func(t *testing.T, s *server, req *http.Request) {
				s.rate = newRateLimiter(1, 60, 64)
				ip := netip.MustParseAddr("192.0.2.90")
				if got := s.rate.allow(ip); got != rateAllowed {
					t.Fatalf("priming rate-limit decision = %v, want rateAllowed", got)
				}
				req.RemoteAddr = ip.String() + ":1234"
			},
		},
		{
			name:   "client table capacity",
			status: http.StatusServiceUnavailable,
			setup: func(t *testing.T, s *server, req *http.Request) {
				s.rate = newRateLimiter(99, 60, 64)
				for i := 1; i <= 64; i++ {
					ip := netip.AddrFrom4([4]byte{198, 18, byte(i / 256), byte(i)})
					if got := s.rate.allow(ip); got != rateAllowed {
						t.Fatalf("priming client %d decision = %v, want rateAllowed", i, got)
					}
				}
				req.RemoteAddr = "203.0.113.201:1234"
			},
		},
		{
			name:   "invalid client address",
			status: http.StatusServiceUnavailable,
			setup: func(_ *testing.T, _ *server, req *http.Request) {
				req.RemoteAddr = "not-an-ip-address"
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestGateway("http://127.0.0.1:9/dns-query")
			body := &trackingBody{}
			req := httptest.NewRequest(http.MethodPost, defaultDoHPath, nil)
			req.Body = body
			req.ContentLength = -1
			req.Header.Set("Content-Type", "application/dns-message")
			tc.setup(t, s, req)

			rec := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			s.doh(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.status, rec.Body.String())
			}
			if body.read {
				t.Fatal("POST body was read before admission rejection")
			}
			if len(rec.deadlines) != 1 || rec.deadlines[0].IsZero() {
				t.Fatalf("read deadlines = %v, want one active short deadline", rec.deadlines)
			}
		})
	}
}

func TestDoHPreAdmissionRejectionWithoutPOSTBodyDoesNotSetReadDeadline(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	s.rate = newRateLimiter(1, 60, 64)
	ip := netip.MustParseAddr("192.0.2.91")
	if got := s.rate.allow(ip); got != rateAllowed {
		t.Fatalf("priming rate-limit decision = %v, want rateAllowed", got)
	}

	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, nil)
	req.RemoteAddr = ip.String() + ":1234"
	req.Header.Set("Content-Type", "application/dns-message")
	rec := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	s.doh(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("status = %d, want 429", rec.Code)
	}
	if len(rec.deadlines) != 0 {
		t.Fatalf("read deadlines = %v, want none for a bodyless POST", rec.deadlines)
	}
}

func TestHandlersBoundBodiesTheyLeaveUnread(t *testing.T) {
	tests := []struct {
		name   string
		method string
		path   string
		status int
	}{
		{name: "unsupported DoH method", method: http.MethodPut, path: defaultDoHPath, status: http.StatusMethodNotAllowed},
		{name: "ignored DoH GET body", method: http.MethodGet, path: defaultDoHPath, status: http.StatusBadRequest},
		{name: "unsupported health method", method: http.MethodPost, path: "/health", status: http.StatusMethodNotAllowed},
		{name: "unsupported root method", method: http.MethodPost, path: "/", status: http.StatusMethodNotAllowed},
		{name: "ignored root body", method: http.MethodGet, path: "/", status: http.StatusOK},
		{name: "unknown path", method: http.MethodPost, path: "/unknown", status: http.StatusNotFound},
		{name: "non-canonical path", method: http.MethodPost, path: "/%68ealth", status: http.StatusNotFound},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestGateway("http://127.0.0.1:9/dns-query")
			body := &trackingBody{}
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.Body = body
			req.ContentLength = -1
			rec := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			s.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tc.status, rec.Body.String())
			}
			if body.read {
				t.Fatal("handler read a body that should have been left for bounded cleanup")
			}
			if len(rec.deadlines) != 1 || rec.deadlines[0].IsZero() {
				t.Fatalf("read deadlines = %v, want one active short deadline", rec.deadlines)
			}
		})
	}
}

func TestDoHKeepsPOSTReadDeadlineWhenBodyIsNotConsumed(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*server) *http.Request
		want  int
	}{
		{
			name: "unsupported content type",
			setup: func(_ *server) *http.Request {
				req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader("unread body"))
				req.Header.Set("Content-Type", "text/plain")
				return req
			},
			want: http.StatusUnsupportedMediaType,
		},
		{
			name: "advertised oversized body",
			setup: func(s *server) *http.Request {
				s.maxBody = 512
				req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader("unread body"))
				req.Header.Set("Content-Type", "application/dns-message")
				req.ContentLength = 513
				return req
			},
			want: http.StatusRequestEntityTooLarge,
		},
		{
			name: "streaming oversized body",
			setup: func(s *server) *http.Request {
				s.maxBody = 512
				req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(strings.Repeat("x", 600)))
				req.Header.Set("Content-Type", "application/dns-message")
				req.ContentLength = -1
				return req
			},
			want: http.StatusRequestEntityTooLarge,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestGateway("http://127.0.0.1:9/dns-query")
			req := tc.setup(s)
			rec := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
			s.doh(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status = %d, want %d", rec.Code, tc.want)
			}
			if len(rec.deadlines) != 1 || rec.deadlines[0].IsZero() {
				t.Fatalf("read deadlines = %v, want only the active short deadline", rec.deadlines)
			}
		})
	}
}

func TestDoHClearsPOSTReadDeadlineAfterBodyEOF(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader("not a DNS message"))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := &readDeadlineRecorder{ResponseRecorder: httptest.NewRecorder()}

	s.doh(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	if len(rec.deadlines) != 2 || rec.deadlines[0].IsZero() || !rec.deadlines[1].IsZero() {
		t.Fatalf("read deadlines = %v, want set then clear after body EOF", rec.deadlines)
	}
}

func TestUpstreamTransportCapsResponseHeaders(t *testing.T) {
	const concurrency = 3
	transport := newUpstreamTransport(concurrency)
	defer transport.CloseIdleConnections()

	if transport.MaxResponseHeaderBytes != int64(defaultMaxHeaderBytes) {
		t.Fatalf("MaxResponseHeaderBytes = %d, want %d", transport.MaxResponseHeaderBytes, defaultMaxHeaderBytes)
	}
	if transport.MaxIdleConns != concurrency || transport.MaxIdleConnsPerHost != concurrency || transport.MaxConnsPerHost != concurrency {
		t.Fatalf("connection limits = (%d, %d, %d), want %d", transport.MaxIdleConns, transport.MaxIdleConnsPerHost, transport.MaxConnsPerHost, concurrency)
	}
	if transport.Proxy != nil {
		t.Fatal("upstream transport must not use environment-configured proxies")
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Oversized", strings.Repeat("x", defaultMaxHeaderBytes))
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	client := &http.Client{Transport: transport}
	resp, err := client.Get(upstream.URL)
	if err == nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		t.Fatal("request unexpectedly accepted an oversized upstream response header")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "header") {
		t.Fatalf("error = %v, want a response-header size error", err)
	}
}

func TestHasSingleDNSMessageContentType(t *testing.T) {
	tests := []struct {
		name   string
		values []string
		want   bool
	}{
		{name: "missing", want: false},
		{name: "single value", values: []string{"application/dns-message"}, want: true},
		{name: "single value with parameter", values: []string{"application/dns-message; charset=binary"}, want: true},
		{name: "malformed parameter", values: []string{"application/dns-message; charset="}, want: false},
		{name: "duplicate identical values", values: []string{"application/dns-message", "application/dns-message"}, want: false},
		{name: "conflicting values", values: []string{"application/dns-message", "text/plain"}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := make(http.Header)
			for _, value := range tt.values {
				header.Add("Content-Type", value)
			}
			if got := hasSingleDNSMessageContentType(header); got != tt.want {
				t.Fatalf("hasSingleDNSMessageContentType(%v) = %t, want %t", tt.values, got, tt.want)
			}
		})
	}
}

func TestDoHRejectsDuplicateRequestContentType(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(testQuery(13))))
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Add("Content-Type", "text/plain")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415 for duplicate Content-Type fields; body=%s", rec.Code, rec.Body.String())
	}
}

func TestDoHRejectsDuplicateUpstreamContentType(t *testing.T) {
	query := testQuery(14)
	response := testResponse(query)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Content-Type", "application/dns-message")
		w.Header().Add("Content-Type", "text/plain")
		_, _ = w.Write(response)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 for duplicate upstream Content-Type fields; body=%s", rec.Code, rec.Body.String())
	}
}

func TestDoHRejectsInvalidUpstreamContentType(t *testing.T) {
	query := testQuery(14)
	response := testResponse(query)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(response)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestDoHRejectsUpstreamResponseLargerThanConfiguredLimit(t *testing.T) {
	query := testQuery(15)
	body := &trackingBody{}
	s := newTestGateway("http://127.0.0.1:8053/dns-query")
	s.maxBody = 64
	s.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Header:        http.Header{"Content-Type": []string{"application/dns-message"}},
			ContentLength: 65,
			Body:          body,
			Request:       r,
		}, nil
	})
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	// Content-Length already proves this body exceeds the limit. Do not spend
	// another full body-read budget on a connection that must be discarded.
	if body.read {
		t.Fatal("known-oversized upstream response body should not be read")
	}
}

func TestDrainBoundedBodyStopsAtLimitPlusOne(t *testing.T) {
	body := &countingReader{remaining: 100}
	if err := drainBoundedBody(body, 4); err != nil {
		t.Fatalf("drainBoundedBody error = %v, want nil", err)
	}
	if body.read != 5 {
		t.Fatalf("drained %d bytes, want the 5-byte detection bound", body.read)
	}
}

func TestDrainBoundedBodyReturnsErrNoProgressForStalledReader(t *testing.T) {
	if err := drainBoundedBody(noProgressReader{}, 32); err != io.ErrNoProgress {
		t.Fatalf("error = %v, want %v", err, io.ErrNoProgress)
	}
}

func TestDoHRejectsInvalidUpstreamResponse(t *testing.T) {
	query := testQuery(4)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("not-a-dns-response"))
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestDoHRejectsMismatchedResponseID(t *testing.T) {
	query := testQuery(5)
	response := testResponse(query)
	response[1] = 0x99
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(response)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestDoHAcceptsCaseInsensitiveResponseQuestion(t *testing.T) {
	query := testQuery(31)
	response := testResponse(query)
	qEnd, ok := parseDNSMessage(response, true)
	if !ok {
		t.Fatal("test response should be valid")
	}
	for i := 13; i < qEnd-4; i++ {
		if response[i] >= 'a' && response[i] <= 'z' {
			response[i] -= 'a' - 'A'
		}
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(response)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
}

func TestDoHRejectsMismatchedResponseOpcode(t *testing.T) {
	query := testQuery(32)
	query[2] |= 0x10 // Opcode 2 (IQUERY) in the query.
	// testResponse always writes flags 0x81, which is opcode 0 (QUERY), so the
	// response opcode differs from the query's opcode 2 and the gateway's
	// opcode-mismatch branch is exercised.
	response := testResponse(query)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(response)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestDoHRejectsMismatchedResponseQuestion(t *testing.T) {
	query := testQuery(16)
	response := testResponse(query)
	// Corrupt the response question: flip a byte inside the QNAME. The message
	// is still well-formed DNS, but it no longer answers the asked question.
	response[17] = 'x'
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(response)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestDoHRejectsInvalidGETQuery(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	req := httptest.NewRequest(http.MethodGet, defaultDoHPath+"?dns=not-valid-dns", nil)
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
}

func TestDoHReturnsServiceUnavailableWhenClientTableIsFull(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	s.rate = newRateLimiter(99, 60, 64)
	for i := 1; i <= 64; i++ {
		ip := netip.AddrFrom4([4]byte{198, 18, byte(i / 256), byte(i)})
		if got := s.rate.allow(ip); got != rateAllowed {
			t.Fatalf("client %d decision = %v, want rateAllowed", i, got)
		}
	}

	query := testQuery(26)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.RemoteAddr = "203.0.113.201:1234"
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("Retry-After = %q, want 1", got)
	}
}

func TestDoHReturnsServiceUnavailableWhenClientAddressIsInvalid(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(testQuery(29))))
	req.RemoteAddr = "not-an-ip-address"
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != "1" {
		t.Fatalf("Retry-After = %q, want 1", got)
	}
}

func TestSecondsUntilWindowReset(t *testing.T) {
	for _, tc := range []struct {
		unixSeconds uint64
		windowSec   uint64
		want        uint64
	}{
		{unixSeconds: 0, windowSec: 37, want: 37},
		{unixSeconds: 1, windowSec: 37, want: 36},
		{unixSeconds: 36, windowSec: 37, want: 1},
		{unixSeconds: 37, windowSec: 37, want: 37},
		{unixSeconds: 74, windowSec: 37, want: 37},
	} {
		if got := secondsUntilWindowReset(tc.unixSeconds, tc.windowSec); got != tc.want {
			t.Errorf("secondsUntilWindowReset(%d, %d) = %d, want %d", tc.unixSeconds, tc.windowSec, got, tc.want)
		}
	}
}

func TestDoHRateLimitRetryAfterUntilWindowReset(t *testing.T) {
	query := testQuery(6)
	response := testResponse(query)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(response)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	s.rate = newRateLimiter(1, 37, 64)

	req1 := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req1.Header.Set("Content-Type", "application/dns-message")
	req1.RemoteAddr = "192.0.2.20:1234"
	rec1 := httptest.NewRecorder()
	s.doh(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first status = %d, want 200", rec1.Code)
	}

	req2 := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req2.Header.Set("Content-Type", "application/dns-message")
	req2.RemoteAddr = "192.0.2.20:5678"
	rec2 := httptest.NewRecorder()
	s.doh(rec2, req2)
	if rec2.Code != http.StatusTooManyRequests {
		t.Fatalf("second status = %d, want 429", rec2.Code)
	}
	retryAfter, err := strconv.ParseUint(rec2.Header().Get("Retry-After"), 10, 64)
	if err != nil || retryAfter == 0 || retryAfter > s.rate.windowSec {
		t.Fatalf("Retry-After = %q; want 1..%d seconds", rec2.Header().Get("Retry-After"), s.rate.windowSec)
	}
}

func TestDoHRejectsNonSuccessUpstreamStatus(t *testing.T) {
	query := testQuery(7)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "temporary failure", http.StatusServiceUnavailable)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestDoHRejectsNonOKUpstreamStatus(t *testing.T) {
	// This gateway's fixed local-upstream contract requires HTTP 200. A 204
	// has no response body and must be rejected like any other non-200 status.
	query := testQuery(41)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dns-message")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestDoHRejectsOversizedUpstreamResponse(t *testing.T) {
	query := testQuery(8)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		oversized := append([]byte(nil), testResponse(query)...)
		oversized = append(oversized, bytes.Repeat([]byte{0}, defaultMaxBodyBytes)...)
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(oversized)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

func TestDoHRejectsUpstreamRedirect(t *testing.T) {
	query := testQuery(9)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// t.Fatal must not be called from a non-test goroutine.
		t.Error("redirect target should never receive the DNS request")
	}))
	defer target.Close()

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer upstream.Close()

	s := newTestGateway(upstream.URL)
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query)))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
}

// TestDoHUpstreamDeadlineReturnsGatewayTimeout checks that an upstream deadline
// maps to 504, not 502, both when it expires before response headers arrive and
// when it expires while the body is read. The request context is already past
// its deadline, so each case fails at once instead of waiting out the real
// 6-second upstream budget.
func TestDoHUpstreamDeadlineReturnsGatewayTimeout(t *testing.T) {
	query := testQuery(60)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	tests := []struct {
		name      string
		transport roundTripFunc
	}{
		{
			name: "deadline before response headers",
			transport: func(r *http.Request) (*http.Response, error) {
				return nil, r.Context().Err()
			},
		},
		{
			name: "deadline while reading response body",
			transport: func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    http.StatusOK,
					Header:        http.Header{"Content-Type": []string{"application/dns-message"}},
					ContentLength: -1,
					Body:          errReadCloser{err: r.Context().Err()},
					Request:       r,
				}, nil
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestGateway("http://127.0.0.1:9/dns-query")
			s.client.Transport = tc.transport
			req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query))).WithContext(ctx)
			req.Header.Set("Content-Type", "application/dns-message")
			rec := httptest.NewRecorder()
			s.doh(rec, req)
			if rec.Code != http.StatusGatewayTimeout {
				t.Fatalf("status = %d, want 504; body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestDoHUpstreamDeadlineDuringErrorBodyDrainReturnsGatewayTimeout(t *testing.T) {
	query := testQuery(61)
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()

	for _, tc := range []struct {
		name        string
		status      int
		contentType string
	}{
		{name: "non-200 response", status: http.StatusServiceUnavailable, contentType: "application/dns-message"},
		{name: "invalid content type", status: http.StatusOK, contentType: "application/json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestGateway("http://127.0.0.1:9/dns-query")
			s.client.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode:    tc.status,
					Header:        http.Header{"Content-Type": []string{tc.contentType}},
					ContentLength: -1,
					Body:          errReadCloser{err: r.Context().Err()},
					Request:       r,
				}, nil
			})

			req := httptest.NewRequest(http.MethodPost, defaultDoHPath, strings.NewReader(string(query))).WithContext(ctx)
			req.Header.Set("Content-Type", "application/dns-message")
			rec := httptest.NewRecorder()
			s.doh(rec, req)
			if rec.Code != http.StatusGatewayTimeout {
				t.Fatalf("status = %d, want 504; body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

// TestWriteUpstreamFailureMapsErrorsToStatus pins the upstream failure contract:
// only a deadline expiry is a 504; every other error, and a nil error from a
// drain with nothing to report, is a 502 carrying the caller's message.
func TestWriteUpstreamFailureMapsErrorsToStatus(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
		wantMsg    string
	}{
		{name: "deadline", err: context.DeadlineExceeded, wantStatus: http.StatusGatewayTimeout, wantMsg: "dns upstream timeout"},
		{name: "wrapped deadline", err: fmt.Errorf("drain: %w", context.DeadlineExceeded), wantStatus: http.StatusGatewayTimeout, wantMsg: "dns upstream timeout"},
		{name: "other error", err: io.ErrUnexpectedEOF, wantStatus: http.StatusBadGateway, wantMsg: "bad message"},
		{name: "nil error", err: nil, wantStatus: http.StatusBadGateway, wantMsg: "bad message"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			writeUpstreamFailure(rec, tc.err, "bad message")
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if got, want := rec.Body.String(), `{"error":"`+tc.wantMsg+`"}`+"\n"; got != want {
				t.Fatalf("body = %q, want %q", got, want)
			}
		})
	}
}

func TestHealthReportsUpstreamReadiness(t *testing.T) {
	// Upstream accepting a real TLS handshake: health is OK.
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	upstream.StartTLS()

	s := newTestGateway(upstream.URL + "/dns-query")
	rec := httptest.NewRecorder()
	s.health(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// A successful result is cached briefly, so a second health check does not
	// need another handshake even if the upstream disappears immediately.
	upstream.Close()
	rec = httptest.NewRecorder()
	s.health(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("cached status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}

	// Once the cache expires, the next check probes again and reports failure.
	s.probeAt = time.Now().Add(-upstreamProbeCacheTTL)
	rec = httptest.NewRecorder()
	s.health(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expired-cache status = %d, want 503; body=%s", rec.Code, rec.Body.String())
	}

	// Upstream refusing connections: health reports 503 starting state.
	s = newTestGateway("http://127.0.0.1:1/dns-query")
	rec = httptest.NewRecorder()
	s.health(rec, httptest.NewRequest(http.MethodGet, "/health", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
}

func TestHealthAndRootAllowOnlyGetAndHead(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	handlers := map[string]http.HandlerFunc{"health": s.health, "root": s.root}
	for name, h := range handlers {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, "/", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s: status = %d, want 405", name, rec.Code)
		}
		if got := rec.Header().Get("Allow"); got != "GET, HEAD" {
			t.Fatalf("%s: Allow = %q, want %q", name, got, "GET, HEAD")
		}
	}

	rec := httptest.NewRecorder()
	s.root(rec, httptest.NewRequest(http.MethodHead, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD /: status = %d, want 200", rec.Code)
	}
}

func TestParseClientIPStripsIPv6Zone(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	r.RemoteAddr = "[fe80::1%eth0]:8080"
	got := parseClientIP(r, false)
	want := netip.MustParseAddr("fe80::1")
	if got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestCleanupIntervalIsCapped(t *testing.T) {
	if got, want := cleanupInterval(5), 5*time.Second; got != want {
		t.Fatalf("cleanupInterval(5) = %s, want %s", got, want)
	}
	if got, want := cleanupInterval(maxRateWindowSec), time.Duration(maxCleanupIntervalSec)*time.Second; got != want {
		t.Fatalf("cleanupInterval(%d) = %s, want %s", maxRateWindowSec, got, want)
	}
}

func TestRateLimiterCleanupRemovesExpiredEntries(t *testing.T) {
	r := newRateLimiter(5, 60, 64)
	ip := netip.MustParseAddr("192.0.2.30")
	if r.allow(ip) != rateAllowed {
		t.Fatal("first request should be allowed")
	}
	sh := &r.shards[int(addrHash(ip)%shardCount)]
	entry := sh.m[ip]
	entry.window-- // pretend the entry belongs to the previous window
	sh.m[ip] = entry
	r.cleanup()
	if got := len(sh.m); got != 0 {
		t.Fatalf("expired entries left after cleanup = %d, want 0", got)
	}
}

func TestParseDNSMessageReportsQuestionEnd(t *testing.T) {
	query := testQuery(40)
	qEnd, ok := parseDNSMessage(query, false)
	if !ok || qEnd != len(query) {
		t.Fatalf("parseDNSMessage = (%d, %t), want (%d, true)", qEnd, ok, len(query))
	}

	withTrailing := append(append([]byte(nil), query...), 0xff)
	if qEnd, ok := parseDNSMessage(withTrailing, false); ok || qEnd != 0 {
		t.Fatalf("message with trailing bytes = (%d, %t), want (0, false)", qEnd, ok)
	}
}

func TestParseClientIPUsesRightmostForwardedAddressOnlyWhenTrusted(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	r.RemoteAddr = "127.0.0.1:8080"
	// A client may prepend arbitrary values; a trusted append-style proxy puts
	// the observed peer address at the right edge of the chain.
	r.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.7")
	if got, want := parseClientIP(r, true), netip.MustParseAddr("198.51.100.7"); got != want {
		t.Fatalf("trusted: got %s, want rightmost address %s", got, want)
	}
	if got, want := parseClientIP(r, false), netip.MustParseAddr("127.0.0.1"); got != want {
		t.Fatalf("untrusted: got %s, want remote address %s", got, want)
	}
}

func TestParseClientIPIgnoresCFConnectingIP(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	r.RemoteAddr = "127.0.0.1:8080"
	r.Header.Set("CF-Connecting-IP", "198.51.100.7")
	if got, want := parseClientIP(r, true), netip.MustParseAddr("127.0.0.1"); got != want {
		t.Fatalf("got %s, want remote address %s when only CF-Connecting-IP is supplied", got, want)
	}
}

func TestParseClientIPDoesNotFallBackToEarlierForwardedValues(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	r.RemoteAddr = "127.0.0.1:8080"
	r.Header.Set("X-Forwarded-For", "198.51.100.7, not-an-ip")
	if got, want := parseClientIP(r, true), netip.MustParseAddr("127.0.0.1"); got != want {
		t.Fatalf("got %s, want remote address %s for malformed rightmost value", got, want)
	}
}

func TestParseClientIPUsesLastForwardedHeaderValue(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	r.RemoteAddr = "127.0.0.1:8080"
	r.Header.Add("X-Forwarded-For", "203.0.113.9")
	r.Header.Add("X-Forwarded-For", "198.51.100.7")
	if got, want := parseClientIP(r, true), netip.MustParseAddr("198.51.100.7"); got != want {
		t.Fatalf("got %s, want final header value %s", got, want)
	}
}

func TestParseClientIPSupportsForwardedClientPort(t *testing.T) {
	for _, tt := range []struct {
		name  string
		value string
		want  netip.Addr
	}{
		{name: "IPv4", value: "198.51.100.7:443", want: netip.MustParseAddr("198.51.100.7")},
		{name: "IPv6", value: "[2001:db8::7]:443", want: netip.MustParseAddr("2001:db8::7")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
			r.RemoteAddr = "127.0.0.1:8080"
			r.Header.Set("X-Forwarded-For", tt.value)
			if got := parseClientIP(r, true); got != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
		})
	}
}

func TestRouteDispatchesPathsAndReturnsJSON404(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")

	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/nope", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown path status = %d, want 404", rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Fatalf("404 Content-Type = %q, want JSON", got)
	}

	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("root status = %d, want 200", rec.Code)
	}

	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, defaultDoHPath, nil))
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, POST" {
		t.Fatalf("DoH path dispatch: status=%d Allow=%q, want 405 and %q", rec.Code, rec.Header().Get("Allow"), "GET, POST")
	}
}

func TestServeHTTPDoesNotRedirectNonCanonicalPaths(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	for _, requestPath := range []string{
		"/unknown//path",
		"/unknown/../dns-query",
		"/dns-query//",
		"/%68ealth",    // encoded spelling of a reserved endpoint
		"/dns%2Dquery", // encoded spelling of the configured DoH endpoint
	} {
		t.Run(requestPath, func(t *testing.T) {
			rec := httptest.NewRecorder()
			s.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, requestPath, strings.NewReader("ignored")))
			if rec.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want 404; body=%s", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Location"); got != "" {
				t.Fatalf("unexpected redirect Location %q", got)
			}
			if got := rec.Header().Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
				t.Fatalf("Content-Type = %q, want JSON", got)
			}
		})
	}
}

func TestServeHTTPAllowsCanonicalEscapingForConfiguredPath(t *testing.T) {
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	s.dohPath = "/doh path"
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/doh%20path", nil))
	// The configured path contains a space, so its canonical URL spelling is
	// percent-escaped. It should reach DoH validation, not become a 404.
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("canonical escaped path status = %d, want 400 from missing dns parameter; body=%s", rec.Code, rec.Body.String())
	}
}

func TestProbeUpstreamBoundedByDeadline(t *testing.T) {
	// An endpoint that accepts TCP but never speaks TLS must fail the probe
	// within the probe timeout rather than waiting for the peer to close.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			// Keep the peer silent during the TLS handshake, then exit as soon
			// as the probe's deadline closes the client connection. A fixed
			// sleep would leave this goroutine and socket alive after the test.
			_, _ = io.Copy(io.Discard, c)
			_ = c.Close()
		}
	}()

	s := &server{upstreamHost: ln.Addr().String()}
	start := time.Now()
	if s.probeUpstream() {
		t.Fatal("probe should fail against a non-speaking TCP endpoint")
	}
	if elapsed := time.Since(start); elapsed > upstreamProbeTimeout+500*time.Millisecond {
		t.Fatalf("probe took %s, want it bounded by the %s probe timeout", elapsed, upstreamProbeTimeout)
	}
}

func TestValidDNSMessageNameLengthBoundary(t *testing.T) {
	// Three 63-byte labels (192 bytes) plus a final label plus the root label.
	build := func(lastLabel int) []byte {
		var qname []byte
		for i := 0; i < 3; i++ {
			qname = append(qname, 63)
			qname = append(qname, bytes.Repeat([]byte{'a'}, 63)...)
		}
		qname = append(qname, byte(lastLabel))
		qname = append(qname, bytes.Repeat([]byte{'a'}, lastLabel)...)
		return append(qname, 0)
	}
	if !validDNSMessage(queryWithQName(50, build(61)), false) {
		t.Fatal("expected a 255-byte wire-format name to be accepted")
	}
	if validDNSMessage(queryWithQName(51, build(62)), false) {
		t.Fatal("expected a 256-byte wire-format name to be rejected")
	}
}

func TestRateLimiterKeepsMappedIPv4ClientsSeparate(t *testing.T) {
	// IPv4-mapped IPv6 addresses must not collapse into a single /64 key.
	r := newRateLimiter(1, 60, 64)
	a := netip.MustParseAddr("::ffff:192.0.2.1")
	b := netip.MustParseAddr("::ffff:192.0.2.2")
	if r.allow(a) != rateAllowed || r.allow(b) != rateAllowed {
		t.Fatal("distinct mapped IPv4 clients must have independent quotas")
	}
	if r.allow(netip.MustParseAddr("192.0.2.1")) == rateAllowed {
		t.Fatal("mapped and plain spellings of one IPv4 client must share a quota")
	}
}

// readDNSQuery does not re-check the decoded size of GET queries because the
// encoded ceiling EncodedLen(maxBody) already implies it. This pins that
// implication across the configurable MAX_DNS_MESSAGE_BYTES range.
func TestEncodedCeilingImpliesDecodedLimit(t *testing.T) {
	for _, maxBody := range []int{512, 8192, 9216, 9217, 65535} {
		encoded := base64.RawURLEncoding.EncodedLen(maxBody)
		if decoded := base64.RawURLEncoding.DecodedLen(encoded); decoded > maxBody {
			t.Errorf("maxBody=%d: encoded ceiling %d decodes to %d bytes", maxBody, encoded, decoded)
		}
	}
}

// TestReadLimitedExactHintAllocatesOnce pins the pre-sizing guarantee that the
// README documents: when the size hint matches the body, the body is read to
// EOF using the single buffer allocated from the hint.
func TestReadLimitedExactHintAllocatesOnce(t *testing.T) {
	for _, n := range []int{0, 45, 300, 4000, 8192} {
		body := strings.Repeat("x", n)
		src := strings.NewReader(body)
		allocs := testing.AllocsPerRun(100, func() {
			src.Reset(body)
			got, tooLarge, err := readLimited(src, 8192, int64(n))
			if err != nil || tooLarge || len(got) != n {
				t.Errorf("n=%d: readLimited = (len %d, %t, %v), want (len %d, false, nil)", n, len(got), tooLarge, err, n)
			}
		})
		if allocs > 1 {
			t.Fatalf("n=%d: readLimited allocs/op = %.0f, want at most 1 for an exact size hint", n, allocs)
		}
	}

	got, tooLarge, err := readLimited(strings.NewReader(""), 8192, 0)
	if err != nil || tooLarge || len(got) != 0 || cap(got) != 1 {
		t.Fatalf("zero-length exact hint: readLimited = (len=%d, cap=%d, %t, %v), want (0, 1, false, nil)", len(got), cap(got), tooLarge, err)
	}
}

// TestReadLimitedLimitPlusOneBoundsGrowth checks that an unknown-length source
// is cut off at limit+1 bytes and never buffered beyond that bound.
func TestReadLimitedLimitPlusOneBoundsGrowth(t *testing.T) {
	const limit = 1000
	src := &countingReader{remaining: 1 << 20}
	got, tooLarge, err := readLimited(src, limit, -1)
	if err != nil || !tooLarge || got != nil {
		t.Fatalf("readLimited = (%d bytes, %t, %v), want (nil, true, nil)", len(got), tooLarge, err)
	}
	if src.read != limit+1 {
		t.Fatalf("source consumed %d bytes, want exactly limit+1 = %d", src.read, limit+1)
	}
}

func TestReadLimitedInitialCapacityDoesNotExceedLimitPlusOne(t *testing.T) {
	const limit = int64(4)
	got, tooLarge, err := readLimited(strings.NewReader("ab"), limit, -1)
	if err != nil || tooLarge || string(got) != "ab" {
		t.Fatalf("readLimited = (%q, %t, %v), want (ab, false, nil)", got, tooLarge, err)
	}
	if cap(got) > int(limit+1) {
		t.Fatalf("initial buffer capacity = %d, want at most limit+1 = %d", cap(got), limit+1)
	}
}

func TestReadLimitedReturnsErrNoProgressForStalledReader(t *testing.T) {
	_, tooLarge, err := readLimited(noProgressReader{}, 32, -1)
	if err != io.ErrNoProgress {
		t.Fatalf("error = %v, want %v", err, io.ErrNoProgress)
	}
	if tooLarge {
		t.Fatal("a stalled reader is not an oversized body")
	}
}

func TestReadLimited(t *testing.T) {
	for _, tc := range []struct {
		name     string
		in       string
		limit    int64
		hint     int64
		want     string
		tooLarge bool
	}{
		{"within limit, no hint", "abcd", 4, -1, "abcd", false},
		{"within limit, exact hint", "abcd", 4, 4, "abcd", false},
		{"over limit", "abcde", 4, -1, "", true},
		{"hint larger than limit is ignored", "ab", 4, 1 << 40, "ab", false},
		{"lying small hint", "abcd", 4, 1, "abcd", false},
	} {
		got, tooLarge, err := readLimited(strings.NewReader(tc.in), tc.limit, tc.hint)
		if err != nil || tooLarge != tc.tooLarge || string(got) != tc.want {
			t.Errorf("%s: got (%q, %t, %v), want (%q, %t, nil)", tc.name, got, tooLarge, err, tc.want, tc.tooLarge)
		}
	}
}

// chunkedReader returns its data in pseudo-random pieces, the way a network
// body arrives, so readLimited is exercised with short reads rather than one
// large Read.
type chunkedReader struct {
	data  []byte
	chunk int
	rnd   *rand.Rand
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	if len(c.data) == 0 {
		return 0, io.EOF
	}
	n := 1 + c.rnd.Intn(c.chunk)
	n = min(n, len(p), len(c.data))
	copy(p, c.data[:n])
	c.data = c.data[n:]
	return n, nil
}

// TestReadLimitedRandomizedChunkedReads checks readLimited against short reads
// for bodies below, at, and above the limit, with exact, lying, and absent
// size hints. The seed is fixed so any failure is reproducible.
func TestReadLimitedRandomizedChunkedReads(t *testing.T) {
	rnd := rand.New(rand.NewSource(1))
	for iter := 0; iter < 2000; iter++ {
		limit := int64(512 + rnd.Intn(8000))
		n := rnd.Intn(int(limit) + 300)
		src := make([]byte, n)
		rnd.Read(src)

		hint := int64(-1)
		switch rnd.Intn(3) {
		case 0:
			hint = int64(n)
		case 1:
			hint = int64(rnd.Intn(int(limit) + 2000))
		}
		cr := &chunkedReader{data: append([]byte(nil), src...), chunk: 1 + rnd.Intn(700), rnd: rnd}
		got, tooLarge, err := readLimited(cr, limit, hint)
		if err != nil {
			t.Fatalf("iter %d: unexpected error: %v", iter, err)
		}
		if n > int(limit) {
			if !tooLarge || got != nil {
				t.Fatalf("iter %d: n=%d limit=%d hint=%d: want tooLarge with nil data, got tooLarge=%t len=%d",
					iter, n, limit, hint, tooLarge, len(got))
			}
			continue
		}
		if tooLarge || !bytes.Equal(got, src) {
			t.Fatalf("iter %d: n=%d limit=%d hint=%d: data mismatch (tooLarge=%t, len=%d)",
				iter, n, limit, hint, tooLarge, len(got))
		}
	}
}

func FuzzParseDNSMessage(f *testing.F) {
	f.Add(testQuery(1), false)
	f.Add(testResponse(testQuery(2)), true)
	f.Add(testResponseWithPrefixedCompressedOwner(testQuery(3)), true)
	f.Add([]byte{0xc0, 0x0c, 0x00, 0x01}, true)
	f.Add([]byte{0x12, 0x34, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1, 0xc0, 0x0c}, true)
	f.Fuzz(func(t *testing.T, msg []byte, wantResponse bool) {
		qEnd, ok := parseDNSMessage(msg, wantResponse)
		if !ok && qEnd != 0 {
			t.Fatalf("invalid DNS message returned non-zero question end %d", qEnd)
		}
		if ok && (qEnd < 12 || qEnd > len(msg)) {
			t.Fatalf("valid DNS message returned question end %d outside [12, %d]", qEnd, len(msg))
		}
	})
}

// TestPlainDNSParamMatchesParseQuery pins the GET fast path to url.ParseQuery.
// Whenever plainDNSParam accepts a raw query, ParseQuery must produce exactly
// that single dns value with no error; the fallback handles every other shape.
func TestPlainDNSParamMatchesParseQuery(t *testing.T) {
	for _, raw := range []string{
		"dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE",
		"dns=a-b_C9",
	} {
		v, ok := plainDNSParam(raw)
		if !ok {
			t.Fatalf("plainDNSParam(%q) rejected a plain base64url value", raw)
		}
		values, err := url.ParseQuery(raw)
		if err != nil || len(values) != 1 || len(values["dns"]) != 1 || values["dns"][0] != v {
			t.Fatalf("ParseQuery(%q) = (%v, %v), want single dns value %q", raw, values, err, v)
		}
	}

	// Each of these must take the fallback path, so the existing parser's
	// rejections and percent-decoding still apply.
	for _, raw := range []string{
		"",
		"dns=",
		"dns",
		"other=AAA",
		"dns=AAA&dns=BBB",
		"dns=AAA&extra=1",
		"dns=AAA;x",
		"dns=AA%2BA",
		"dns=AA+A",
		"dns=AAA=",
		"dns=AA\nA",
		"DNS=AAA",
		"xdns=AAA",
	} {
		if v, ok := plainDNSParam(raw); ok {
			t.Fatalf("plainDNSParam(%q) = %q, want fallback", raw, v)
		}
	}

	// Randomized agreement: for arbitrary raw queries built from separators,
	// escapes and base64url characters, an accepted fast-path value must match
	// what url.ParseQuery returns for the same query.
	const alphabet = "AZaz09-_+%&;=?#/. \r\n\x00\xff"
	prefixes := []string{"dns=", "dns", "", "x=", "dns=dns="}
	rnd := rand.New(rand.NewSource(7))
	accepted := 0
	for iter := 0; iter < 20000; iter++ {
		var b strings.Builder
		b.WriteString(prefixes[rnd.Intn(len(prefixes))])
		for n := rnd.Intn(20); n > 0; n-- {
			b.WriteByte(alphabet[rnd.Intn(len(alphabet))])
		}
		raw := b.String()
		v, ok := plainDNSParam(raw)
		if !ok {
			continue
		}
		accepted++
		values, err := url.ParseQuery(raw)
		if err != nil || len(values) != 1 || len(values["dns"]) != 1 || values["dns"][0] != v {
			t.Fatalf("plainDNSParam accepted %q with value %q, but ParseQuery = (%v, %v)", raw, v, values, err)
		}
	}
	if accepted == 0 {
		t.Fatal("randomized check accepted no inputs; the agreement check would be vacuous")
	}
}

// BenchmarkReadDNSQueryGET measures the GET parsing path for a typical
// base64url-encoded query, the form most DoH clients use.
func BenchmarkReadDNSQueryGET(b *testing.B) {
	encoded := base64.RawURLEncoding.EncodeToString(testQuery(7))
	req := httptest.NewRequest(http.MethodGet, defaultDoHPath+"?dns="+encoded, nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, status, _ := readDNSQuery(req, defaultMaxBodyBytes); status != 0 {
			b.Fatalf("status = %d", status)
		}
	}
}

// TestIsDNSMessageContentTypeFastPathMatchesParse pins the exact-match fast
// path to the full media-type parse: case variants and parameters must keep
// their previous results, and look-alike media types must still be rejected.
func TestIsDNSMessageContentTypeFastPathMatchesParse(t *testing.T) {
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"application/dns-message", true},
		{"Application/DNS-Message", true},
		{"application/dns-message; charset=binary", true},
		{"application/dns-message;", true}, // mime.ParseMediaType accepts a trailing semicolon
		{"application/dns-messages", false},
		{"application/dns-message/extra", false},
		{"text/plain", false},
		{"", false},
	} {
		if got := isDNSMessageContentType(tc.value); got != tc.want {
			t.Errorf("isDNSMessageContentType(%q) = %t, want %t", tc.value, got, tc.want)
		}
	}
}

// TestIsDNSMessageContentTypeExactValueDoesNotAllocate guards the optimization
// itself: the common exact media type must not reach mime.ParseMediaType.
func TestIsDNSMessageContentTypeExactValueDoesNotAllocate(t *testing.T) {
	allocations := testing.AllocsPerRun(100, func() {
		if !isDNSMessageContentType("application/dns-message") {
			panic("exact application/dns-message was rejected")
		}
	})
	if allocations != 0 {
		t.Fatalf("isDNSMessageContentType allocated %.1f objects for the exact media type; want 0", allocations)
	}
}

// BenchmarkContentTypeCheck measures the exact-match fast path that the DoH
// handler takes for every POST, the form real clients send.
func BenchmarkContentTypeCheck(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if !isDNSMessageContentType(dnsMessageMediaType) {
			b.Fatal("exact media type rejected")
		}
	}
}

// BenchmarkContentTypeCheckFullParse measures the mime.ParseMediaType path that
// the fast path replaces, so the performance note can be reproduced directly.
func BenchmarkContentTypeCheckFullParse(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		mediaType, _, err := mime.ParseMediaType(dnsMessageMediaType)
		if err != nil || !strings.EqualFold(mediaType, dnsMessageMediaType) {
			b.Fatal("exact media type rejected")
		}
	}
}

// TestParseDNSResponseSmallMessageDoesNotAllocate pins the stack-resident
// compression map: a typical response must validate without any heap work.
func TestParseDNSResponseSmallMessageDoesNotAllocate(t *testing.T) {
	resp := testResponse(testQuery(8))
	allocations := testing.AllocsPerRun(100, func() {
		if _, ok := parseDNSMessage(resp, true); !ok {
			panic("valid response was rejected")
		}
	})
	if allocations != 0 {
		t.Fatalf("parseDNSMessage allocated %.1f objects for a small response; want 0", allocations)
	}
}

// txtRDATAOfLength returns TXT RDATA of exactly n bytes, split into
// character-strings of at most 255 bytes each.
func txtRDATAOfLength(n int) []byte {
	var out []byte
	for rem := n; rem > 0; {
		l := min(rem-1, 255)
		out = append(out, byte(l))
		out = append(out, make([]byte, l)...)
		rem -= 1 + l
	}
	return out
}

// TestParseDNSResponseAcrossStackBufferBoundary validates responses on both
// sides of the stack-buffer size (offsetStackBytes*4 bytes). The stack and heap
// offset maps must give identical results across the whole range.
func TestParseDNSResponseAcrossStackBufferBoundary(t *testing.T) {
	limit := offsetStackBytes * 4
	query := testQuery(9)
	for n := limit - 128; n <= limit+128; n++ {
		resp := append([]byte(nil), testResponse(query)...)
		resp[7] = 2 // Two answer records: the base A record and the TXT record.
		resp = append(resp, testResourceRecord(16, txtRDATAOfLength(n))...)
		if !validDNSMessage(resp, true) {
			t.Fatalf("response of %d bytes (boundary %d) was rejected", len(resp), limit)
		}
	}
}

// BenchmarkParseDNSResponse measures validation of a typical small upstream
// response, the path that uses the stack-resident compression-offset map.
func BenchmarkParseDNSResponse(b *testing.B) {
	resp := testResponse(testQuery(7))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, ok := parseDNSMessage(resp, true); !ok {
			b.Fatal("valid response was rejected")
		}
	}
}

func TestGetenvTrimsValueAndFallsBackOnBlank(t *testing.T) {
	t.Setenv("DOH_TEST_GETENV", "  value  ")
	if got := getenv("DOH_TEST_GETENV", "fallback"); got != "value" {
		t.Fatalf("getenv trimmed value = %q, want %q", got, "value")
	}
	t.Setenv("DOH_TEST_GETENV", "   ")
	if got := getenv("DOH_TEST_GETENV", "fallback"); got != "fallback" {
		t.Fatalf("getenv blank value = %q, want fallback", got)
	}
}

func TestGetenvBoolBlankUsesFallback(t *testing.T) {
	t.Setenv("DOH_TEST_BOOL", "   ")
	if got := getenvBool("DOH_TEST_BOOL", true); !got {
		t.Fatal("blank boolean with true fallback should be true")
	}
	if got := getenvBool("DOH_TEST_BOOL", false); got {
		t.Fatal("blank boolean with false fallback should be false")
	}
}

func TestNewRateLimiterClampsOutOfRangeParameters(t *testing.T) {
	check := func(name string, r *rateLimiter) {
		t.Helper()
		if r.limit != defaultRateLimit || r.windowSec != defaultRateWindowSec || r.maxEntries != defaultClientEntries {
			t.Fatalf("%s: limit=%d window=%d maxEntries=%d, want defaults %d/%d/%d",
				name, r.limit, r.windowSec, r.maxEntries, defaultRateLimit, defaultRateWindowSec, defaultClientEntries)
		}
	}
	check("zero values", newRateLimiter(0, 0, 0))
	check("above maxima", newRateLimiter(maxRateLimit+1, maxRateWindowSec+1, maxClientEntries+1))
}

func TestDrainUpstreamErrorBodySkipsKnownOversizedBody(t *testing.T) {
	body := &trackingBody{}
	resp := &http.Response{ContentLength: 65, Body: body}
	if err := drainUpstreamErrorBody(resp, 64); err != nil {
		t.Fatalf("drainUpstreamErrorBody error = %v, want nil", err)
	}
	if body.read {
		t.Fatal("error body with Content-Length above the limit was read; it should be discarded unread")
	}

	small := &countingReader{remaining: 3}
	resp = &http.Response{ContentLength: 3, Body: io.NopCloser(small)}
	if err := drainUpstreamErrorBody(resp, 64); err != nil {
		t.Fatalf("small error body: drainUpstreamErrorBody error = %v", err)
	}
	if small.read != 3 {
		t.Fatalf("small error body drained %d bytes, want 3", small.read)
	}
}

func TestDoHRejectsOversizedDNSValueWithExtraParameter(t *testing.T) {
	// An "&" disables the separator-less fast-fail, so this exercises the
	// encoded-length check after url.ParseQuery extracts the dns value.
	s := newTestGateway("http://127.0.0.1:9/dns-query")
	long := strings.Repeat("A", defaultMaxGetQuerySize+1)
	req := httptest.NewRequest(http.MethodGet, defaultDoHPath+"?dns="+long+"&x=1", nil)
	rec := httptest.NewRecorder()
	s.doh(rec, req)
	if rec.Code != http.StatusRequestURITooLong {
		t.Fatalf("status = %d, want 414; body=%s", rec.Code, rec.Body.String())
	}
}

func TestReadDNSQueryReportsBodyReadErrorAsBadRequest(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, defaultDoHPath, nil)
	req.Body = errReadCloser{err: io.ErrUnexpectedEOF}
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/dns-message")
	_, _, status, consumed := readDNSQuery(req, defaultMaxBodyBytes)
	if status != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", status)
	}
	if consumed {
		t.Fatal("a failed body read must not report the body as consumed")
	}
}

func TestUpstreamReadyReturnsCachedResultWhileProbeRunning(t *testing.T) {
	// A zero probeAt makes the cache stale, so only the probeRunning branch can
	// answer. The upstream is unreachable; a real probe would report false.
	s := newTestGateway("http://127.0.0.1:1/dns-query")
	s.probeRunning = true
	s.probeOK = true
	if !s.upstreamReady() {
		t.Fatal("while a probe runs, the last cached success should be returned")
	}
	if !s.probeRunning {
		t.Fatal("a caller must not clear the in-flight probe marker")
	}

	s.probeOK = false
	if s.upstreamReady() {
		t.Fatal("while a probe runs, the last cached failure should be returned")
	}
}

func TestDNSQuestionEqualComparesNamesCaseInsensitively(t *testing.T) {
	upper := queryWithQName(82, []byte{0x03, 'W', 'W', 'W', 0x00})
	lower := queryWithQName(82, []byte{0x03, 'w', 'w', 'w', 0x00})
	upperEnd, ok := parseDNSMessage(upper, false)
	if !ok {
		t.Fatal("upper-case query should validate")
	}
	lowerEnd, ok := parseDNSMessage(lower, false)
	if !ok {
		t.Fatal("lower-case query should validate")
	}
	if !dnsQuestionEqual(upper, upperEnd, lower, lowerEnd) || !dnsQuestionEqual(lower, lowerEnd, upper, upperEnd) {
		t.Fatal("question names differing only in ASCII case should compare equal")
	}

	shorter := queryWithQName(82, []byte{0x01, 'w', 0x00})
	shorterEnd, ok := parseDNSMessage(shorter, false)
	if !ok {
		t.Fatal("shorter query should validate")
	}
	if dnsQuestionEqual(upper, upperEnd, shorter, shorterEnd) {
		t.Fatal("question sections of different length must not compare equal")
	}

	otherType := append([]byte(nil), lower...)
	otherType[len(otherType)-1] = 0x1c // QTYPE AAAA instead of A
	otherEnd, ok := parseDNSMessage(otherType, false)
	if !ok {
		t.Fatal("AAAA query should validate")
	}
	if dnsQuestionEqual(upper, upperEnd, otherType, otherEnd) {
		t.Fatal("questions with different QTYPE must not compare equal")
	}
}

func TestValidDNSMessageRejectsTruncatedQuestionLabel(t *testing.T) {
	// The label claims 10 bytes, but only 7 follow before the message ends.
	query := queryWithQName(83, []byte{10, 'a', 'b', 'c'})
	if validDNSMessage(query, false) {
		t.Fatal("expected a question label longer than the message to be rejected")
	}
}

func TestValidDNSResponseRejectsRDLengthPastMessageEnd(t *testing.T) {
	response := testResponse(testQuery(79))
	// RDLENGTH sits at offset 39-40. Claim 9 bytes where only 4 remain.
	response[39], response[40] = 0x00, 0x09
	if validDNSMessage(response, true) {
		t.Fatal("expected RDLENGTH extending past the message to be rejected")
	}
}

func TestValidDNSResponseRejectsMalformedNameRDATA(t *testing.T) {
	response := append([]byte(nil), testQuery(78)...)
	response[2], response[3] = 0x81, 0x80
	response[6], response[7] = 0, 1
	// CNAME RDATA whose label claims 5 bytes but holds only 2.
	response = append(response, testResourceRecord(dnsTypeCNAME, []byte{5, 'a', 'b'})...)
	if validDNSMessage(response, true) {
		t.Fatal("expected CNAME RDATA with a truncated name to be rejected")
	}
}

func TestValidDNSResponseRejectsShortTSIGFixedFields(t *testing.T) {
	owner := []byte{3, 'k', 'e', 'y', 0}
	// Algorithm name, then only 10 bytes where the fixed fields need 16.
	rdata := append([]byte{0x0b, 'h', 'm', 'a', 'c', '-', 's', 'h', 'a', '2', '5', '6', 0}, make([]byte, 10)...)
	response := testResponse(testQuery(80))
	response[10], response[11] = 0, 1
	response = append(response, testTSIGRecord(owner, rdata, 255, 0)...)
	if validDNSMessage(response, true) {
		t.Fatal("expected TSIG with truncated fixed fields after the algorithm name to be rejected")
	}
}

func TestDNSRDataRejectsTruncatedFixedFields(t *testing.T) {
	name := []byte{1, 'x', 0}
	for _, tc := range []struct {
		name  string
		rtype uint16
		rdata []byte
	}{
		{"SRV short fixed fields", dnsTypeSRV, []byte{0, 1, 0, 2}},
		{"MX missing preference", dnsTypeMX, []byte{0}},
		{"KX missing preference", dnsTypeKX, []byte{0}},
		{"NAPTR short fixed fields", dnsTypeNAPTR, []byte{0, 1, 0}},
		{"NAPTR short character-string", dnsTypeNAPTR, []byte{0, 1, 0, 2, 200, 's'}},
		{"NAPTR missing third character-string", dnsTypeNAPTR, []byte{0, 1, 0, 2, 1, 's', 1, 's'}},
		{"SIG fixed fields only", dnsTypeSIG, make([]byte, 18)},
		{"SIG without signature", dnsTypeSIG, append(make([]byte, 18), name...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flags := make([]uint8, (len(tc.rdata)+3)/4)
			if markDNSRDataOffsets(tc.rdata, tc.rtype, 0, len(tc.rdata), flags) {
				t.Fatal("accepted truncated RDATA")
			}
		})
	}
}
