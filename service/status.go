package service

import (
	"context"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
)

// CertStatus is the service's status for a certificate. The zero value means
// unknown and is never returned with a nil error, so a caller that tests for
// Unrevoked cannot mistake a failed lookup for a good certificate.
type CertStatus int

// Certificate statuses returned by the service, spelled as the service spells
// them (apps/tqsl.cpp:3408-3418).
const (
	// Unrevoked means the certificate is current.
	Unrevoked CertStatus = iota + 1
	// Superseded means a newer certificate exists for the callsign. The
	// service writes "Superceded".
	Superseded
	// Expired means the certificate has expired.
	Expired
	// BadSerial means the service does not know the serial number.
	BadSerial
)

// CertStatus looks up a certificate by its decimal serial number. An HTTP
// status of 400 or above is an error wrapping ErrUnexpectedResponse, as
// TrustedQSL's CURLOPT_FAILONERROR makes libcurl fail (apps/tqsl.cpp:3952); a
// lower final status, a redirect the client did not follow included, has its
// body read. A status word other than the four known ones is an error wrapping
// ErrUnexpectedResponse; TrustedQSL's caller treats it as "can't tell" and goes
// on (apps/tqsl.cpp:3421-3422). A reply over 1 MiB is also an error wrapping
// ErrUnexpectedResponse. TrustedQSL sets no limit; the bound is go-gabbi's, so
// that a server cannot make it hold an unbounded reply. Every error returns the
// zero CertStatus. PCRE2 gives up on some very long replies. TrustedQSL sets
// its result to "Unknown" before the match and keeps it when the match fails
// (apps/tqsl.cpp:3958, 3961-3966), so it reports "Unknown" for them;
// CertStatus reads the status from them.
func (c *Client) CertStatus(ctx context.Context, serial *big.Int) (CertStatus, error) {
	if c == nil || c.HTTP == nil {
		return 0, ErrNoClient
	}
	if serial == nil {
		return 0, fmt.Errorf("serial: %w", ErrUnexpectedResponse)
	}
	req, err := c.request(ctx, http.MethodGet, "/lotw/crl", url.Values{"serial": {serial.String()}}, nil)
	if err != nil {
		return 0, err
	}
	resp, err := c.do(req, "certificate status")
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		return 0, ErrUnexpectedResponse
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return 0, transportError(ctx, "certificate status", err)
	}
	if len(b) > 1<<20 {
		return 0, ErrUnexpectedResponse
	}
	return parseCertStatus(b)
}

// parseCertStatus reads the status the way apps/tqsl.cpp:3961-3966 does, with
// the pattern ".*<Status>(.*)</Status>.*" of apps/tqsl_prefs.h:81 and a dot
// that matches a newline: no XML parsing. The reply ends at its first NUL byte.
// The text runs from the last "<Status>" that has a "</Status>" after it to the
// last "</Status>", and is trimmed. A word other than the four known ones is an
// error, so that a caller cannot take a word go-gabbi does not know for a good
// certificate; TrustedQSL's caller treats it as "can't tell" and goes on
// (apps/tqsl.cpp:3421-3422). PCRE2 gives up on some very long replies and
// TrustedQSL then reports "Unknown", where this reads the status.
func parseCertStatus(b []byte) (CertStatus, error) {
	const open, closing = "<Status>", "</Status>"
	s := cutAtNUL(string(b))
	end := strings.LastIndex(s, closing)
	if end < 0 {
		return 0, ErrUnexpectedResponse
	}
	start := strings.LastIndex(s[:end], open)
	if start < 0 {
		return 0, ErrUnexpectedResponse
	}
	switch strings.Trim(s[start+len(open):end], tqslSpace) {
	case "Unrevoked":
		return Unrevoked, nil
	case "Superceded":
		return Superseded, nil
	case "Expired":
		return Expired, nil
	case "Bad serial":
		return BadSerial, nil
	default:
		return 0, ErrUnexpectedResponse
	}
}
