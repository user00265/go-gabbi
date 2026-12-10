package service

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"mime"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// errorClass names the reason an upload or status parse ended, so a test can
// tell a rejection from an unexpected reply.
func errorClass(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, ErrRejected) && !errors.Is(err, ErrUnexpectedResponse):
		return "rejected"
	case errors.Is(err, ErrUnexpectedResponse) && !errors.Is(err, ErrRejected):
		return "unexpected"
	}
	return "other: " + err.Error()
}

// TestParseUploadResponseMatchesTrustedQSL holds hand-written upload replies
// and their outcomes. Each follows apps/tqsl.cpp:3243-3305 with the default
// patterns of apps/tqsl_prefs.h:71-73, compiled the way wxWidgets 3.2 does
// (dot matches a newline). TestParseResponsesMatchTrustedQSL checks the same
// behavior against PCRE2.
func TestParseUploadResponseMatchesTrustedQSL(t *testing.T) {
	const (
		accepted = "<!-- .UPL. accepted -->\n"
		started  = "Started processing"
		failed   = "Your certificate request contains error"
	)
	message := func(text string) string { return accepted + "<!-- .UPLMESSAGE. " + text + " -->" }
	for _, tc := range []struct {
		name    string
		body    string
		kind    UploadKind
		class   string
		message string
	}{
		// tqsl.cpp:3252, 3268-3274: ".*" spans lines, so any number of lines may
		// sit between the two phrases.
		{"request: lines between the phrases", message(started + "\nmore\n" + failed), RequestUpload, "rejected", ""},
		// tqsl.cpp:3251, 3258-3259 then 3268: the indent is removed before the
		// check, and the newline stays.
		{"request: indented second line", message(started + " x\n  " + failed), RequestUpload, "rejected", ""},
		// tqsl.cpp:3260, 3282: only the file type of the upload picks the check.
		{"log: same text is accepted", message(started + "\nmore\n" + failed), LogUpload, "ok", started + "\nmore\n" + failed},
		// tqsl.cpp:3252: the pattern needs a newline between the phrases.
		{"request: both phrases on one line", message(started + " " + failed), RequestUpload, "ok", started + " " + failed},
		// tqsl.cpp:3251, 3258-3259: spaces after a newline go, the newline stays.
		{"multi-line message keeps its newlines", message("line1\n    line2\n  line3"), LogUpload, "ok", "line1\nline2\nline3"},
		// tqsl.cpp:3281-3289: no message is still a success.
		{"accepted without a message", "<!-- .UPL. accepted -->", LogUpload, "ok", ""},
		// tqsl.cpp:3256: lowercased and trimmed.
		{"ACCEPTED", "<!-- .UPL. ACCEPTED -->", LogUpload, "ok", ""},
		{"padded status text", "<!-- .UPL.   accepted \t-->", RequestUpload, "ok", ""},
		// tqsl_prefs.h:73 is greedy and its dot matches a newline, so the message
		// runs to the last "-->" in the body.
		{"message runs to the last arrow", message("hello -->\n<p>x</p>\n<!-- footer"), LogUpload, "ok",
			"hello -->\n<p>x</p>\n<!-- footer"},
		{"message with several arrows", message("a --> b --> c"), LogUpload, "ok", "a --> b --> c"},
		{"empty message", message(""), LogUpload, "ok", ""},
		// tqsl.cpp:3302-3304 with tqsl_prefs.h:71: a marker the pattern does not
		// match is an unexpected response, whatever the case or spacing.
		{"no space after the comment opener", "<!--.UPL. accepted -->", LogUpload, "unexpected", ""},
		{"two spaces after the comment opener", "<!--  .UPL. accepted -->", LogUpload, "unexpected", ""},
		{"lower case UPL", "<!-- .upl. accepted -->", LogUpload, "unexpected", ""},
		{"no marker", "no marker", LogUpload, "unexpected", ""},
		{"empty body", "", LogUpload, "unexpected", ""},
		// "[^-]+" stops at a hyphen, so the closing arrow no longer follows.
		{"hyphen inside the status text", "<!-- .UPL. accept-ed -->", LogUpload, "unexpected", ""},
		// The dots in ".UPL." are unescaped, so any character fits there.
		{"wildcard dots", "<!-- xUPLx accepted -->", LogUpload, "ok", ""},
		// ".UPLMESSAGE." fits the status pattern with "ESSAGE. text" as the status,
		// which is not "accepted", so the reply is a rejection.
		{"message comment alone is read as a status", "<!-- .UPLMESSAGE. File queued -->", LogUpload, "rejected", "File queued"},
		{"message comment first wins the status", "<!-- .UPLMESSAGE. x -->\n" + accepted, LogUpload, "rejected", ""},
		// tqsl.cpp:3291-3300.
		{"rejected with a message", "<!-- .UPL. rejected -->\n<!-- .UPLMESSAGE. Invalid file -->", LogUpload, "rejected", "Invalid file"},
		// wxString::FromAscii (wxWidgets 3.2.12) turns each byte into one
		// character, so a dot faces one byte and a UTF-8 sequence is two or three.
		{"UTF-8 sequence where a dot is", "<!-- \xc3\xa9UPL\xc3\xa9 accepted -->", LogUpload, "unexpected", ""},
		{"three-byte sequence where a dot is", "<!-- \xe2\x82\xacUPL. accepted -->", LogUpload, "unexpected", ""},
		{"single high bytes where dots are", "<!-- \xffUPL\xff accepted -->", LogUpload, "ok", ""},
		{"UTF-8 sequence in a message marker", accepted + "<!-- \xc3\xa9UPLMESSAGE\xc3\xa9 hi -->", LogUpload, "ok", ""},
		{"message keeps the service's bytes", message("caf\xc3\xa9 \xff"), LogUpload, "ok", "caf\xc3\xa9 \xff"},
		// FromAscii(c_str()) ends the text at the first NUL byte (tqsl.cpp:3246).
		{"reply ends at a NUL byte", "<!-- .UPL. rejected -->\x00<!-- .UPL. accepted -->", LogUpload, "rejected", ""},
		{"NUL before the marker", "x\x00" + accepted, LogUpload, "unexpected", ""},
		{"NUL cuts the message", accepted + "<!-- .UPLMESSAGE. a\x00b -->", LogUpload, "ok", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseUploadResponse(tc.body, tc.kind)
			if class := errorClass(err); class != tc.class {
				t.Fatalf("outcome %s (%v), want %s", class, err, tc.class)
			}
			var rejected *RejectedError
			switch tc.class {
			case "ok":
				if got.Message != tc.message {
					t.Errorf("message %q, want %q", got.Message, tc.message)
				}
			case "rejected":
				if !errors.As(err, &rejected) {
					t.Fatalf("no RejectedError in %v", err)
				}
				if tc.message != "" && rejected.Message != tc.message {
					t.Errorf("rejection message %q, want %q", rejected.Message, tc.message)
				}
			}
		})
	}
}

// TestUploadRejectsUnknownKind checks that no request is made for a kind
// other than LogUpload and RequestUpload, the zero value included.
func TestUploadRejectsUnknownKind(t *testing.T) {
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	defer s.Close()
	c := Client{HTTP: s.Client(), BaseURL: s.URL}
	for _, kind := range []UploadKind{0, -1, 3, 100} {
		t.Run(strconv.Itoa(int(kind)), func(t *testing.T) {
			r := &countingReader{}
			_, err := c.Upload(context.Background(), r, "x.tq8", kind)
			if !errors.Is(err, ErrInvalidUpload) || errors.Is(err, ErrTransport) {
				t.Fatalf("error %v, want ErrInvalidUpload only", err)
			}
			if r.reads != 0 {
				t.Errorf("input read %d times", r.reads)
			}
		})
	}
	if n := requests.Load(); n != 0 {
		t.Fatalf("server received %d requests, want none", n)
	}
}

// TestUploadSendsFilenameAsGiven checks that the name goes into the part
// as the caller wrote it, as apps/tqsl.cpp:3189 sends its name, whatever
// the kind.
func TestUploadSendsFilenameAsGiven(t *testing.T) {
	for _, kind := range []UploadKind{LogUpload, RequestUpload} {
		for _, name := range []string{"<TQSLUpl 20261209-1234> a.tq8", "/tmp/req.dat", "noextension"} {
			t.Run(fmt.Sprintf("%d/%s", kind, name), func(t *testing.T) {
				var got string
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mr, err := r.MultipartReader()
					if err != nil {
						t.Error(err)
						return
					}
					p, err := mr.NextPart()
					if err != nil {
						t.Error(err)
						return
					}
					_, params, err := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
					if err != nil {
						t.Error(err)
					}
					got = params["filename"]
					_, _ = io.WriteString(w, "<!-- .UPL. accepted -->")
				}))
				defer s.Close()
				c := Client{HTTP: s.Client(), BaseURL: s.URL}
				if _, err := c.Upload(context.Background(), strings.NewReader("x"), name, kind); err != nil {
					t.Fatal(err)
				}
				if got != name {
					t.Errorf("filename %q, want %q", got, name)
				}
			})
		}
	}
}

func TestCertStatusZeroValueIsNotUnrevoked(t *testing.T) {
	if Unrevoked == 0 {
		t.Fatal("Unrevoked is the zero value")
	}
	var unset CertStatus
	if unset == Unrevoked || unset == Superseded || unset == Expired || unset == BadSerial {
		t.Fatalf("zero CertStatus equals a known status: %d", unset)
	}
	serve := func(status int, body string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}))
	}
	closed := serve(200, "")
	closed.Close()
	ok := serve(200, "<Status>Unrevoked</Status>")
	defer ok.Close()
	failing := serve(500, "<Status>Unrevoked</Status>")
	defer failing.Close()
	garbled := serve(200, "<html>down</html>")
	defer garbled.Close()
	unknown := serve(200, "<Status>new</Status>")
	defer unknown.Close()
	large := serve(200, "<Status>Unrevoked</Status>"+strings.Repeat(" ", 1<<20))
	defer large.Close()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		name   string
		client *Client
		ctx    context.Context
		serial *big.Int
		want   error
	}{
		{"no client", &Client{}, context.Background(), big.NewInt(1), ErrNoClient},
		{"nil serial", &Client{HTTP: ok.Client(), BaseURL: ok.URL}, context.Background(), nil, ErrUnexpectedResponse},
		{"transport failure", &Client{HTTP: closed.Client(), BaseURL: closed.URL}, context.Background(), big.NewInt(1), ErrTransport},
		{"cancelled", &Client{HTTP: ok.Client(), BaseURL: ok.URL}, cancelled, big.NewInt(1), ErrTransport},
		{"http error", &Client{HTTP: failing.Client(), BaseURL: failing.URL}, context.Background(), big.NewInt(1), ErrUnexpectedResponse},
		{"garbled page", &Client{HTTP: garbled.Client(), BaseURL: garbled.URL}, context.Background(), big.NewInt(1), ErrUnexpectedResponse},
		{"unknown status word", &Client{HTTP: unknown.Client(), BaseURL: unknown.URL}, context.Background(), big.NewInt(1), ErrUnexpectedResponse},
		{"oversize body", &Client{HTTP: large.Client(), BaseURL: large.URL}, context.Background(), big.NewInt(1), ErrUnexpectedResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.client.CertStatus(tc.ctx, tc.serial)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
			if got != 0 || got == Unrevoked {
				t.Errorf("status %d on an error, want the zero value", got)
			}
		})
	}
	control := &Client{HTTP: ok.Client(), BaseURL: ok.URL}
	if got, err := control.CertStatus(context.Background(), big.NewInt(1)); err != nil || got != Unrevoked {
		t.Errorf("control: %d, %v", got, err)
	}
}

// TestParseCertStatusMatchesTrustedQSL follows apps/tqsl.cpp:3961-3966 with
// the pattern of apps/tqsl_prefs.h:81, ".*<Status>(.*)</Status>.*": the first
// group, trimmed, wherever it sits in the body. The last "</Status>" ends the
// group and the last "<Status>" before it starts it.
func TestParseCertStatusMatchesTrustedQSL(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want CertStatus
		err  error
	}{
		{"padded", "<Status> Unrevoked </Status>", Unrevoked, nil},
		{"tabs and newlines around", "<root><Status>\n\tUnrevoked\n</Status></root>", Unrevoked, nil},
		{"no wrapper element", "<Status>Unrevoked</Status>", Unrevoked, nil},
		{"junk around", "junk <Status>Unrevoked</Status> junk", Unrevoked, nil},
		{"ISO-8859-1 declaration", "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<root><Status>Unrevoked</Status></root>", Unrevoked, nil},
		{"trailing elements", "<root><Status>Unrevoked</Status><Other>a</Other></root><x/>", Unrevoked, nil},
		{"trailing broken markup", "<root><Status>Unrevoked</Status></root><broken", Unrevoked, nil},
		{"two Status elements: the last wins", "<root><Status>Expired</Status><Status>Unrevoked</Status></root>", Unrevoked, nil},
		{"two Status elements: the last wins, Expired", "<root><Status>Unrevoked</Status><Status>Expired</Status></root>", Expired, nil},
		{"two equal Status elements", "<root><Status>Unrevoked</Status><Status>Unrevoked</Status></root>", Unrevoked, nil},
		{"two Status elements: the last, unknown", "<root><Status>Unrevoked</Status><Status>new</Status></root>", 0, ErrUnexpectedResponse},
		// The last "<Status>" has no close after it, so the match falls back to
		// the one before.
		{"last Status unterminated", "<Status>Unrevoked</Status><Status>Expired", Unrevoked, nil},
		{"nested open tag", "<Status>Expired<Status>Unrevoked</Status>", Unrevoked, nil},
		{"close tag first", "</Status><Status>Unrevoked", 0, ErrUnexpectedResponse},
		{"Superceded", "<Status>Superceded</Status>", Superseded, nil},
		{"Expired", "<Status>Expired</Status>", Expired, nil},
		{"Bad serial", "<Status>Bad serial</Status>", BadSerial, nil},
		// tqsl.cpp:3408-3418 compares the trimmed text exactly and 3421-3422 treats
		// any other word as "can't tell" and goes on. go-gabbi returns an error, so
		// a caller cannot take a word it does not know for a good certificate.
		{"unknown word", "<Status>new</Status>", 0, ErrUnexpectedResponse},
		{"lower case word", "<Status>unrevoked</Status>", 0, ErrUnexpectedResponse},
		{"corrected spelling", "<Status>Superseded</Status>", 0, ErrUnexpectedResponse},
		{"empty element", "<Status></Status>", 0, ErrUnexpectedResponse},
		{"lower case tag", "<status>Unrevoked</status>", 0, ErrUnexpectedResponse},
		{"tag with an attribute", "<Status id=\"1\">Unrevoked</Status>", 0, ErrUnexpectedResponse},
		{"unclosed", "<Status>Expired", 0, ErrUnexpectedResponse},
		{"empty body", "", 0, ErrUnexpectedResponse},
		// FromAscii(c_str()) ends the text at the first NUL (tqsl.cpp:3961), and
		// reads each byte as one character.
		{"NUL after the element", "<Status>Unrevoked</Status>\x00", Unrevoked, nil},
		{"NUL cuts the element", "<Status>Unrev\x00oked</Status>", 0, ErrUnexpectedResponse},
		{"NUL before the element", "x\x00<Status>Unrevoked</Status>", 0, ErrUnexpectedResponse},
		{"no-break space inside", "<Status>Unrevoked\xa0</Status>", 0, ErrUnexpectedResponse},
		{"non-ASCII byte in the word", "<Status>Unrevok\xe9d</Status>", 0, ErrUnexpectedResponse},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCertStatus([]byte(tc.body))
			if tc.err == nil && err != nil || tc.err != nil && !errors.Is(err, tc.err) {
				t.Fatalf("error %v, want %v", err, tc.err)
			}
			if got != tc.want {
				t.Errorf("status %d, want %d", got, tc.want)
			}
		})
	}
}

// oracleDir holds oracle.c, its input and its output.
const oracleDir = "testdata/uploadresp/"

// oracleBody is one input of oracle.c.
type oracleBody struct{ label, body string }

// unescapeBody reads the escapes of bodies.txt, as oracle.c does.
func unescapeBody(t testing.TB, s string) string {
	t.Helper()
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		i++
		if i >= len(s) {
			t.Fatalf("bodies.txt: trailing backslash in %q", s)
		}
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case 'f':
			b.WriteByte('\f')
		case '0':
			b.WriteByte(0)
		case '\\':
			b.WriteByte('\\')
		case 'x':
			if i+2 >= len(s) {
				t.Fatalf("bodies.txt: short \\x escape in %q", s)
			}
			v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				t.Fatalf("bodies.txt: %v", err)
			}
			b.WriteByte(byte(v))
			i += 2
		default:
			t.Fatalf("bodies.txt: bad escape \\%c", s[i])
		}
	}
	return b.String()
}

// loadBodies reads bodies.txt: label, prefix, then optionally a unit, a
// repeat count and a suffix, separated by tabs.
func loadBodies(t testing.TB) []oracleBody {
	t.Helper()
	data, err := os.ReadFile(oracleDir + "bodies.txt")
	if err != nil {
		t.Fatal(err)
	}
	var bodies []oracleBody
	for _, line := range strings.Split(string(data), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.SplitN(line, "\t", 5)
		if len(f) < 2 {
			t.Fatalf("bodies.txt: no body field in %q", line)
		}
		body := unescapeBody(t, f[1])
		if len(f) > 3 {
			n, err := strconv.Atoi(f[3])
			if err != nil {
				t.Fatalf("bodies.txt: %s: %v", f[0], err)
			}
			body += strings.Repeat(unescapeBody(t, f[2]), n)
		}
		if len(f) > 4 {
			body += unescapeBody(t, f[4])
		}
		bodies = append(bodies, oracleBody{f[0], body})
	}
	return bodies
}

// oracleSteps are the steps oracle.c prints.
var oracleSteps = map[string]bool{
	"subject": true, "status": true, "accepted": true, "message": true,
	"stripped": true, "cert": true, "certstatus": true,
}

// loadOracle reads pcre2.txt into label, then step, then result, and fails on
// a file that does not follow the rules of oracle.c: an unknown step, a step
// printed twice, a missing subject, status, message or certstatus, "accepted"
// unless the status matched, and "stripped" and "cert" unless the message
// matched.
func loadOracle(t *testing.T) map[string]map[string]string {
	t.Helper()
	data, err := os.ReadFile(oracleDir + "pcre2.txt")
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]map[string]string{}
	for i, line := range strings.Split(string(data), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			t.Fatalf("pcre2.txt:%d: malformed line %q", i+1, line)
		}
		if !oracleSteps[f[1]] {
			t.Fatalf("pcre2.txt:%d: unknown step %q", i+1, f[1])
		}
		if rows[f[0]] == nil {
			rows[f[0]] = map[string]string{}
		}
		if _, dup := rows[f[0]][f[1]]; dup {
			t.Fatalf("pcre2.txt:%d: step %q of %q appears twice", i+1, f[1], f[0])
		}
		rows[f[0]][f[1]] = f[2]
	}
	for label, r := range rows {
		matched := func(step string) bool { return strings.HasPrefix(r[step], "match:") }
		for _, step := range []string{"subject", "status", "message", "certstatus"} {
			if _, ok := r[step]; !ok {
				t.Fatalf("pcre2.txt: row %q has no %s step", label, step)
			}
		}
		for step, want := range map[string]bool{
			"accepted": matched("status"), "stripped": matched("message"), "cert": matched("message"),
		} {
			if _, ok := r[step]; ok != want {
				t.Fatalf("pcre2.txt: row %q: step %s present = %v, want %v", label, step, ok, want)
			}
		}
	}
	return rows
}

// groupText writes bytes as oracle.c does: hex, or length and an FNV-1a
// hash for more than 64 bytes.
func groupText(b string) string {
	if len(b) <= 64 {
		return hex.EncodeToString([]byte(b))
	}
	h := uint64(1469598103934665603)
	for i := 0; i < len(b); i++ {
		h = (h ^ uint64(b[i])) * 1099511628211
	}
	return fmt.Sprintf("#%d/%016x", len(b), h)
}

// difference is a row where go-gabbi's certificate status differs from what
// TrustedQSL gives on purpose.
type difference struct {
	trustedQSL string
	goGabbi    string
	status     CertStatus
	why        string
}

// differencesFromTrustedQSL holds the oracle rows where parseCertStatus
// differs from TrustedQSL, by label.
var differencesFromTrustedQSL = map[string]difference{
	"big-status-then-open-tags": {
		trustedQSL: "no match: PCRE2 stops with its match limit (error -47) and wxRegEx::Matches reports false, so the status is Unknown",
		goGabbi:    "Unrevoked: the text of the last <Status> that has a </Status> after it",
		status:     Unrevoked,
		why: "The limit depends on how PCRE2 was built and on the length of the reply, and the parse here is linear. " +
			"The reply is 800 KB of repeated tags after one good element.",
	},
}

// TestParseResponsesMatchTrustedQSL runs go-gabbi's parsers on every body in
// testdata/uploadresp/bodies.txt and compares the outcome with what PCRE2
// gave oracle.c for TrustedQSL's patterns (pcre2.txt). The control flow
// around the patterns is apps/tqsl.cpp:3254-3305 for uploads and 3961-3966
// for the certificate status.
func TestParseResponsesMatchTrustedQSL(t *testing.T) {
	bodies := loadBodies(t)
	rows := loadOracle(t)
	have := map[string]bool{}
	for _, b := range bodies {
		have[b.label] = true
		if rows[b.label] == nil {
			t.Fatalf("body %q has no row in pcre2.txt: regenerate it", b.label)
		}
	}
	for label := range rows {
		if !have[label] {
			t.Fatalf("pcre2.txt row %q has no body in bodies.txt", label)
		}
	}
	for label := range differencesFromTrustedQSL {
		if !have[label] {
			t.Errorf("differencesFromTrustedQSL names %q, which is not an oracle row", label)
		}
	}
	// These rows must exist, by name.
	for _, label := range []string{
		"up-message-greedy-two-comments", "up-message-multiline-indented", "up-message-crlf",
		"up-message-tab-indented", "up-message-only", "up-status-wildcard-dots",
		"up-status-hyphen-inside", "up-status-no-space-after-open", "up-status-lowercase-upl",
		"up-accepted-vt", "req-lines-between", "req-second-line-indented", "req-crlf",
		"cs-padded", "cs-no-wrapper", "cs-junk-around", "cs-iso-8859-1-declaration",
		"cs-two-last-wins", "cs-last-unterminated", "cs-unknown-value",
		"big-marker-at-end", "nonascii-message-latin1", "nul-after-marker", "up-empty-body",
	} {
		if !have[label] {
			t.Errorf("oracle row %q is missing", label)
		}
	}
	for _, b := range bodies {
		t.Run(b.label, func(t *testing.T) {
			r := rows[b.label]
			if want := strconv.Itoa(len(cutAtNUL(b.body))); r["subject"] != want {
				t.Errorf("subject: the oracle read %s bytes, the reply after the NUL cut has %s", r["subject"], want)
			}
			for _, kind := range []UploadKind{LogUpload, RequestUpload} {
				wantClass, wantMessage := tqslUpload(t, r, kind)
				got, err := parseUploadResponse(b.body, kind)
				if class := errorClass(err); class != wantClass {
					t.Errorf("upload kind %d: outcome %s, TrustedQSL %s", kind, class, wantClass)
					continue
				}
				gotMessage := got.Message
				var rejected *RejectedError
				if errors.As(err, &rejected) {
					gotMessage = rejected.Message
				}
				if wantClass != "unexpected" && groupText(gotMessage) != wantMessage {
					t.Errorf("upload kind %d: message %q (%s), TrustedQSL %s", kind, gotMessage, groupText(gotMessage), wantMessage)
				}
			}
			wantStatus, wantErr := tqslCertStatus(t, r)
			got, err := parseCertStatus([]byte(b.body))
			if d, ok := differencesFromTrustedQSL[b.label]; ok {
				if wantErr != nil && errors.Is(err, wantErr) && got == 0 || wantErr == nil && err == nil && got == wantStatus {
					t.Errorf("cert status now agrees with TrustedQSL (%s); remove the entry", r["certstatus"])
				} else if err != nil || got != d.status {
					t.Errorf("cert status %d, %v; the recorded difference is %s (TrustedQSL: %s)", got, err, d.goGabbi, d.trustedQSL)
				}
				return
			}
			if wantErr != nil {
				if !errors.Is(err, wantErr) || got != 0 {
					t.Errorf("cert status: %d, %v; TrustedQSL gives %q, want %v", got, err, r["certstatus"], wantErr)
				}
			} else if err != nil || got != wantStatus {
				t.Errorf("cert status: %d, %v; TrustedQSL gives %q, want %d", got, err, r["certstatus"], wantStatus)
			}
		})
	}
}

// tqslUpload follows apps/tqsl.cpp:3254-3305 over the oracle's pattern
// results: the outcome class and the message, which for a rejection is the
// message go-gabbi keeps in RejectedError (the stripped message of 3258-3259).
func tqslUpload(t *testing.T, r map[string]string, kind UploadKind) (class, message string) {
	t.Helper()
	if !strings.HasPrefix(r["status"], "match:") {
		return "unexpected", "" // 3302-3304
	}
	message, _ = strings.CutPrefix(r["stripped"], "match:")
	if r["accepted"] != "yes" {
		return "rejected", message // 3291-3300
	}
	if kind == RequestUpload && strings.HasPrefix(r["cert"], "match:") {
		return "rejected", message // 3268-3274
	}
	return "ok", message
}

// tqslCertStatus follows apps/tqsl.cpp:3961-3966 and the comparison at
// 3408-3418. A reply that matches no known word is an error here, where
// TrustedQSL's caller treats it as "can't tell" (3421-3422).
func tqslCertStatus(t *testing.T, r map[string]string) (CertStatus, error) {
	t.Helper()
	g, ok := strings.CutPrefix(r["certstatus"], "match:")
	if !ok {
		return 0, ErrUnexpectedResponse
	}
	raw, err := hex.DecodeString(g)
	if err != nil {
		t.Fatalf("certstatus group %q: %v", g, err)
	}
	switch string(raw) {
	case "Unrevoked":
		return Unrevoked, nil
	case "Superceded":
		return Superseded, nil
	case "Expired":
		return Expired, nil
	case "Bad serial":
		return BadSerial, nil
	}
	return 0, ErrUnexpectedResponse
}

// TestCertStatusHTTPStatus follows CURLOPT_FAILONERROR (apps/tqsl.cpp:3952):
// libcurl fails a transfer on an HTTP status of 400 and above and hands over
// the body of a lower one, a final redirect included. The 400 boundary was
// checked by running libcurl 8.24.0 from the TrustedQSL 2.8.7 image against a
// loopback server: CURLOPT_FAILONERROR gave error 22 for 400, 404 and 500, and
// 0 for 200, 201, 204, 300, 302, 304 and 399.
func TestCertStatusHTTPStatus(t *testing.T) {
	const good = "<root><Status>Unrevoked</Status></root>"
	for _, tc := range []struct {
		code int
		want error
	}{
		{200, nil}, {201, nil}, {300, nil}, {302, nil}, {399, nil},
		{400, ErrUnexpectedResponse}, {404, ErrUnexpectedResponse}, {500, ErrUnexpectedResponse},
	} {
		t.Run(strconv.Itoa(tc.code), func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tc.code >= 300 && tc.code < 400 {
					w.Header().Set("Location", "http://127.0.0.1:1/elsewhere")
				}
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, good)
			}))
			defer s.Close()
			hc := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			c := Client{HTTP: hc, BaseURL: s.URL}
			got, err := c.CertStatus(context.Background(), big.NewInt(1))
			if tc.want == nil {
				if err != nil || got != Unrevoked {
					t.Fatalf("got %d, %v, want Unrevoked", got, err)
				}
				return
			}
			if !errors.Is(err, tc.want) || got != 0 {
				t.Fatalf("got %d, %v, want the zero value and %v", got, err, tc.want)
			}
		})
	}
}

// TestUploadIgnoresHTTPStatus pins that Upload reads the reply whatever the
// HTTP status, as UploadFile does: it sets no CURLOPT_FAILONERROR.
func TestUploadIgnoresHTTPStatus(t *testing.T) {
	for _, tc := range []struct {
		code  int
		reply string
		class string
	}{
		{500, "<!-- .UPL. accepted -->", "ok"},
		{404, "<!-- .UPL. rejected -->", "rejected"},
		{503, "no marker", "unexpected"},
	} {
		t.Run(strconv.Itoa(tc.code)+" "+tc.class, func(t *testing.T) {
			s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.reply)
			}))
			defer s.Close()
			c := Client{HTTP: s.Client(), BaseURL: s.URL}
			_, err := c.Upload(context.Background(), strings.NewReader("x"), "x.tq8", LogUpload)
			if class := errorClass(err); class != tc.class {
				t.Fatalf("outcome %s (%v), want %s", class, err, tc.class)
			}
		})
	}
}

// TestReplyLimit checks the 1 MiB bound on the reply of Upload and
// CertStatus: a reply of exactly that size is read, one byte more is an
// error. TrustedQSL sets no limit; the bound is go-gabbi's.
func TestReplyLimit(t *testing.T) {
	const limit = 1 << 20
	serve := func(reply string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			_, _ = io.WriteString(w, reply)
		}))
	}
	pad := func(head string, size int) string { return head + strings.Repeat(" ", size-len(head)) }
	for _, extra := range []int{0, 1} {
		t.Run(fmt.Sprintf("upload+%d", extra), func(t *testing.T) {
			s := serve(pad("<!-- .UPL. accepted -->", limit+extra))
			defer s.Close()
			c := Client{HTTP: s.Client(), BaseURL: s.URL}
			_, err := c.Upload(context.Background(), strings.NewReader("x"), "x.tq8", LogUpload)
			if want := map[int]string{0: "ok", 1: "unexpected"}[extra]; errorClass(err) != want {
				t.Fatalf("outcome %s (%v), want %s", errorClass(err), err, want)
			}
		})
		t.Run(fmt.Sprintf("status+%d", extra), func(t *testing.T) {
			s := serve(pad("<Status>Unrevoked</Status>", limit+extra))
			defer s.Close()
			c := Client{HTTP: s.Client(), BaseURL: s.URL}
			got, err := c.CertStatus(context.Background(), big.NewInt(1))
			if extra == 0 && (err != nil || got != Unrevoked) {
				t.Fatalf("got %d, %v, want Unrevoked", got, err)
			}
			if extra == 1 && (!errors.Is(err, ErrUnexpectedResponse) || got != 0) {
				t.Fatalf("got %d, %v, want the zero value and ErrUnexpectedResponse", got, err)
			}
		})
	}
}

// TestStatusMarkerScanMatchesOracle checks the hand-written scan that
// FuzzUploadResponse relies on against PCRE2's result for the status pattern
// on every body of the oracle.
func TestStatusMarkerScanMatchesOracle(t *testing.T) {
	rows := loadOracle(t)
	n := 0
	for _, b := range loadBodies(t) {
		want := strings.HasPrefix(rows[b.label]["status"], "match:")
		if got := statusMarkerScan(b.body); got != want {
			t.Errorf("%s: scan %v, PCRE2 %v (%s)", b.label, got, want, rows[b.label]["status"])
		}
		n++
	}
	if n < 100 {
		t.Fatalf("checked %d rows", n)
	}
}

// TestWidenNarrow checks that widen gives one rune per byte and that narrow
// undoes it, for every byte value alone and in one string of all 256.
func TestWidenNarrow(t *testing.T) {
	var all []byte
	for i := 0; i < 256; i++ {
		b := byte(i)
		all = append(all, b)
		w := widen(string([]byte{b}))
		if r := []rune(w); len(r) != 1 || r[0] != rune(b) {
			t.Fatalf("widen(%#x) = %q", b, w)
		}
		if got := narrow(w); got != string([]byte{b}) {
			t.Fatalf("narrow(widen(%#x)) = %q", b, got)
		}
	}
	w := widen(string(all))
	if r := []rune(w); len(r) != 256 {
		t.Fatalf("widen of 256 bytes has %d runes", len(r))
	}
	for i, r := range []rune(w) {
		if r != rune(i) {
			t.Fatalf("rune %d is %#x", i, r)
		}
	}
	if got := narrow(w); got != string(all) {
		t.Fatal("narrow(widen(all)) differs")
	}
}
