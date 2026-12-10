package service

import (
	"errors"
	"strings"
	"testing"
)

// statusMarkerScan restates the status pattern of apps/tqsl_prefs.h:71,
// "<!-- .UPL.\s*([^-]+)\s*-->" with a dot that matches any byte, one byte at a
// time. It shares no code with the parser. The text ends at the first NUL
// byte and each byte is one character, as in TrustedQSL. After "<!-- ", a
// byte, "UPL" and a byte, white space is also "not -", so the padding and the
// status text overlap and only their union matters: the pattern matches when
// the run of bytes that are not "-" is not empty and is followed by "-->".
func statusMarkerScan(body string) bool {
	if i := strings.IndexByte(body, 0); i >= 0 {
		body = body[:i]
	}
	for i := 0; i+10 <= len(body); i++ {
		if body[i:i+5] != "<!-- " || body[i+6:i+9] != "UPL" {
			continue
		}
		start := i + 10
		end := start
		for end < len(body) && body[end] != '-' {
			end++
		}
		if end > start && strings.HasPrefix(body[end:], "-->") {
			return true
		}
	}
	return false
}

func FuzzUploadResponse(f *testing.F) {
	// synthetic: format from TrustedQSL apps/tqsl.cpp:3246-3305. The seeds
	// also take every short body of testdata/uploadresp/bodies.txt.
	f.Add("<!-- .UPL. accepted -->\n<!-- .UPLMESSAGE. File queued -->", false)
	f.Add("<!-- .UPL. rejected -->", true)
	for _, b := range loadBodies(f) {
		if len(b.body) <= 4096 {
			f.Add(b.body, false)
			f.Add(b.body, true)
		}
	}
	f.Fuzz(func(t *testing.T, body string, request bool) {
		kind := LogUpload
		if request {
			kind = RequestUpload
		}
		got, err := parseUploadResponse(body, kind)
		found := statusMarkerScan(body)
		switch errorClass(err) {
		case "ok", "rejected":
			if !found {
				t.Fatalf("outcome %v without a status marker in %q", err, body)
			}
		case "unexpected":
			if found {
				t.Fatalf("unexpected response with a status marker in %q", body)
			}
		default:
			t.Fatalf("error %v is neither a rejection nor an unexpected response", err)
		}
		if err == nil && got.Message != strings.Trim(got.Message, tqslSpace) {
			t.Fatalf("message %q is not trimmed", got.Message)
		}
	})
}

func FuzzActivityCSV(f *testing.F) {
	// synthetic: row format from https://lotw.arrl.org/lotw-help/developer-query-lotw-users/.
	f.Add("K1ABC,2024-02-03,04:05:06\n")
	f.Add("bad,row\n")
	f.Add("\xef\xbb\xbf K1ABC , 2024-02-03 , 04:05:06 \n")
	f.Fuzz(func(t *testing.T, body string) {
		users, err := parseActivity(strings.NewReader(body))
		if err != nil && len(users) != 0 {
			t.Fatalf("error %v with %d rows", err, len(users))
		}
		for _, u := range users {
			if u.Callsign == "" || u.Callsign != strings.Trim(u.Callsign, " ") {
				t.Fatalf("callsign %q", u.Callsign)
			}
		}
	})
}

func FuzzCertStatus(f *testing.F) {
	// synthetic: format from TrustedQSL apps/tqsl.cpp:3408-3423. The seeds also
	// take every short body of testdata/uploadresp/bodies.txt.
	f.Add([]byte("<root><Status>Unrevoked</Status></root>"))
	for _, b := range loadBodies(f) {
		if len(b.body) <= 4096 {
			f.Add([]byte(b.body))
		}
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := parseCertStatus(data)
		if err != nil {
			if got != 0 || !errors.Is(err, ErrUnexpectedResponse) {
				t.Fatalf("error %v with status %d", err, got)
			}
			return
		}
		switch got {
		case Unrevoked, Superseded, Expired, BadSerial:
		default:
			t.Fatalf("nil error with status %d", got)
		}
	})
}
