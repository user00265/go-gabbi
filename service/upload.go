package service

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"unicode/utf8"
)

// UploadKind says what an upload carries. The service's reply is read
// differently for each kind, as TrustedQSL does by the type of file it sends
// (apps/tqsl.cpp:3260).
type UploadKind int

// Kinds of upload. The zero value is not a kind.
const (
	// LogUpload is a signed log, a .tq8 file.
	LogUpload UploadKind = iota + 1
	// RequestUpload is a certificate request, a .tq5 file. Its reply is
	// rejected when the message reports a request error (apps/tqsl.cpp:3252,
	// 3268-3274).
	RequestUpload
)

// UploadResult contains the service's upload message.
type UploadResult struct{ Message string }

// ContextReader is an io.Reader that also supports cancellation of an active
// read. ReadContext must return promptly when its context is cancelled. Upload
// calls ReadContext instead of Read when the input implements this interface.
// ReadContext must not retain its buffer after it returns.
type ContextReader interface {
	io.Reader
	ReadContext(context.Context, []byte) (int, error)
}

// Upload sends a file to the service using bounded buffering. The body is
// sent with chunked transfer encoding, because its length is not known.
//
// The reply is read as kind says. Any kind other than LogUpload or
// RequestUpload returns an error wrapping ErrInvalidUpload before a request is
// made. A reply over 1 MiB is an error wrapping ErrUnexpectedResponse.
// TrustedQSL sets no limit; the bound is go-gabbi's, so that a server cannot
// make it hold an unbounded reply. The HTTP status of the reply is ignored, as
// TrustedQSL ignores it. The filename goes into the multipart part as given.
// TrustedQSL names a log "<TQSLUpl 20261209-1234> name.tq8" and sends the path
// of a request (apps/tqsl.cpp:2965, 7410).
//
// Cancellation stops further reads. An input implementing ContextReader can
// interrupt a blocked read on cancellation or when the transport closes the
// request body; Upload waits for any active ReadContext to finish before
// returning. An ordinary io.Reader cannot be interrupted: its blocked Read can
// delay Upload or retain a transport goroutine until the caller unblocks it.
// The caller must not reuse the input while a read remains active. Upload never
// closes the input. Streaming bodies cannot be replayed for 307/308 redirects.
func (c *Client) Upload(ctx context.Context, r io.Reader, filename string, kind UploadKind) (UploadResult, error) {
	if c == nil || c.HTTP == nil {
		return UploadResult{}, ErrNoClient
	}
	if kind != LogUpload && kind != RequestUpload {
		return UploadResult{}, fmt.Errorf("upload kind %d: %w", kind, ErrInvalidUpload)
	}
	if ctx == nil {
		return UploadResult{}, fmt.Errorf("upload: %w", ErrTransport)
	}
	if err := ctx.Err(); err != nil {
		return UploadResult{}, fmt.Errorf("upload: %w: %w", ErrTransport, err)
	}
	if r == nil {
		return UploadResult{}, fmt.Errorf("upload input: %w", ErrTransport)
	}
	var framing bytes.Buffer
	mw := multipart.NewWriter(&framing)
	h := make(textproto.MIMEHeader)
	h.Set("Content-Disposition", fmt.Sprintf(`form-data; name="upfile"; filename="%s"`, strings.NewReplacer("\\", "\\\\", `"`, `\"`, "\r", "", "\n", "").Replace(filename)))
	h.Set("Content-Type", "application/octet-stream")
	_, err := mw.CreatePart(h)
	prefix := append([]byte(nil), framing.Bytes()...)
	framing.Reset()
	if err == nil {
		err = mw.Close()
	}
	if err != nil {
		return UploadResult{}, fmt.Errorf("upload input: %w", ErrTransport)
	}
	inputCtx, cancelInput := context.WithCancel(ctx)
	_, cooperative := r.(ContextReader)
	body := &uploadBody{ctx: inputCtx, cancel: cancelInput, cooperative: cooperative, reader: io.MultiReader(bytes.NewReader(prefix), &uploadInput{ctx: inputCtx, reader: r}, bytes.NewReader(framing.Bytes()))}
	defer func() { _ = body.Close(); body.wait() }()
	req, err := c.request(ctx, http.MethodPost, "/lotw/upload", nil, body)
	if err != nil {
		return UploadResult{}, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := c.do(req, "upload")
	_ = body.Close()
	if err != nil {
		return UploadResult{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if !body.complete.Load() {
		return UploadResult{}, transportError(ctx, "upload input", nil)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return UploadResult{}, transportError(ctx, "upload response", err)
	}
	if len(b) > 1<<20 {
		return UploadResult{}, fmt.Errorf("upload response: %w", ErrUnexpectedResponse)
	}
	return parseUploadResponse(string(b), kind)
}

type uploadInput struct {
	ctx    context.Context
	reader io.Reader
}

func (r *uploadInput) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	var n int
	var err error
	if reader, ok := r.reader.(ContextReader); ok {
		n, err = reader.ReadContext(r.ctx, p)
	} else {
		n, err = r.reader.Read(p)
	}
	if ctxErr := r.ctx.Err(); ctxErr != nil {
		return 0, ctxErr
	}
	return n, err
}

type uploadBody struct {
	ctx         context.Context
	cancel      context.CancelFunc
	reader      io.Reader
	closed      atomic.Bool
	complete    atomic.Bool
	cooperative bool
	mu          sync.Mutex
	stopped     bool
}

func (b *uploadBody) Read(p []byte) (int, error) {
	if b.cooperative {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.stopped {
			return 0, io.ErrClosedPipe
		}
	}
	if b.closed.Load() {
		return 0, io.ErrClosedPipe
	}
	if err := b.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := b.reader.Read(p)
	if err == io.EOF {
		b.complete.Store(true)
	}
	return n, err
}

func (b *uploadBody) Close() error { b.closed.Store(true); b.cancel(); return nil }

func (b *uploadBody) wait() {
	if b.cooperative {
		b.mu.Lock()
		b.stopped = true
		b.mu.Unlock()
	}
}

// tqslSpace is what PCRE2's \s matches and wxString::Trim removes from ASCII
// text: space, tab, newline, vertical tab, form feed and carriage return.
// Go's \s lacks the vertical tab.
const tqslSpace = " \t\n\v\f\r"

// The patterns of apps/tqsl_prefs.h:71-73 and apps/tqsl.cpp:3251-3252, as
// wxWidgets 3.2 compiles them: a dot matches any character, a newline
// included.
var (
	uploadStatusRE  = regexp.MustCompile(`(?s)<!-- .UPL.[\t\n\v\f\r ]*([^-]+)[\t\n\v\f\r ]*-->`)
	uploadMessageRE = regexp.MustCompile(`(?s)<!-- .UPLMESSAGE.[\t\n\v\f\r ]*(.+)[\t\n\v\f\r ]*-->`)
	stripSpacesRE   = regexp.MustCompile(`\n +`)
	certRequestRE   = regexp.MustCompile(`(?s)Started processing.*\n.*Your certificate request contains error`)
)

// widen turns each byte into the rune of the same value, so that a pattern
// sees one character per byte as it does in TrustedQSL: wxString::FromAscii
// (wxWidgets 3.2.12) gives each byte its own character, and a UTF-8 sequence
// is two or three of them.
func widen(s string) string {
	w := make([]byte, 0, 2*len(s))
	for i := 0; i < len(s); i++ {
		w = utf8.AppendRune(w, rune(s[i]))
	}
	return string(w)
}

// narrow undoes widen on a piece of a widened string. Every rune is below 256.
func narrow(s string) string {
	b := make([]byte, 0, len(s))
	for _, r := range s {
		b = append(b, byte(r))
	}
	return string(b)
}

// cutAtNUL ends a reply at its first NUL byte, as FromAscii(c_str()) does in
// apps/tqsl.cpp:3246 and 3961.
func cutAtNUL(body string) string {
	if i := strings.IndexByte(body, 0); i >= 0 {
		return body[:i]
	}
	return body
}

// isAccepted reports whether s, with its ASCII letters lowercased, is
// "accepted", as apps/tqsl.cpp:3256 compares the status. wxString::Lower
// (wxWidgets 3.2.12) lowercases each character with the C library's towlower.
// towlower maps no character from 0x80 to 0xFF to an ASCII letter. The one
// ASCII capital a locale lowers differently is I in Turkish and Azerbaijani,
// and "accepted" has no i.
func isAccepted(s string) bool {
	const want = "accepted"
	if len(s) != len(want) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != want[i] {
			return false
		}
	}
	return true
}

// parseUploadResponse reads a reply as apps/tqsl.cpp:3243-3305 does, with
// the default patterns of apps/tqsl_prefs.h:71-73. The reply ends at its
// first NUL byte and each byte is one character to the patterns. A message
// runs to the last "-->" in the body, and a status marker that does not fit
// the pattern exactly is an unexpected response. The message keeps the
// service's bytes.
func parseUploadResponse(body string, kind UploadKind) (UploadResult, error) {
	wide := widen(cutAtNUL(body))
	status := uploadStatusRE.FindStringSubmatch(wide)
	if status == nil {
		return UploadResult{}, ErrUnexpectedResponse
	}
	text := ""
	if m := uploadMessageRE.FindStringSubmatch(wide); m != nil {
		text = stripSpacesRE.ReplaceAllString(strings.Trim(narrow(m[1]), tqslSpace), "\n")
	}
	if !isAccepted(strings.Trim(narrow(status[1]), tqslSpace)) {
		return UploadResult{}, &RejectedError{Message: text}
	}
	if kind == RequestUpload && certRequestRE.MatchString(text) {
		return UploadResult{}, &RejectedError{Message: text}
	}
	return UploadResult{Message: text}, nil
}
