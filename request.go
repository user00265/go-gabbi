package gabbi

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha1" // TrustedQSL signs request data with SHA-1.
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// RequestKind selects the type of certificate request.
type RequestKind int

const (
	// NewRequest requests a new callsign certificate without a signer.
	NewRequest RequestKind = iota
	// Renewal requests a replacement signed by the existing certificate.
	// Submitting it can immediately invalidate that certificate; callers
	// should show [RenewalWarning] before submission.
	Renewal
	// Additional requests another certificate signed by an existing one.
	Additional
)

// requestEmailMax is the longest email OpenSSL puts in a CSR subject
// (ub_email_address in openssl/asn1.h; testdata/csrname/openssl.txt).
// TQSL_CRQ_EMAIL_MAX is 180 (tqsllib.h:55), but TrustedQSL drops a longer
// email from the subject without an error (openssl_cert.cpp:675-677).
const requestEmailMax = 128

// requestIdentMax is the longest TQSL_IDENT text: TrustedQSL builds it with
// snprintf into char buf[200] (openssl_cert.cpp:508, 628-630).
const requestIdentMax = 199

// DefaultRenewalWindow is TrustedQSL's default renewal window in days. The
// library starts with it (openssl_cert.cpp:910) and the application's
// DEFAULT_CERT_FUZZ has the same value (apps/util.h:27); the application
// passes its own setting to the library (apps/tqsl.cpp:7501-7503).
// [Certificate.Renewable] allows a renewal while fewer days than this have
// passed since expiry.
const DefaultRenewalWindow = 180

// RenewalWarning is the sentence from TrustedQSL's help page on renewing a
// certificate (apps/help/tqslapp/renewing.htm:16).
const RenewalWarning = "Note that if you renew Callsign Certificate before it expires, " +
	"requesting the renewal immediately invalidates the existing Callsign Certificate."

// Request describes a callsign certificate request. Signer is required for
// Renewal and Additional and must match the callsign for Renewal.
type Request struct {
	Kind                                                                    RequestKind
	Callsign, Name, Email, Address1, Address2, City, State, Postal, Country string
	DXCC                                                                    int
	QSONotBefore, QSONotAfter                                               Date
	Signer                                                                  *Credential
}

// BuildRequest creates a .tq5 request and a fresh RSA-1024 private key. The
// caller owns the key and can later pair it with the issued certificate.
// No request is submitted. Validation errors wrap [ErrInvalidRequest]. An
// invalid ident also wraps [ErrInvalidIdent].
//
// Text values are trimmed as TrustedQSL does, then checked against the sizes
// of TrustedQSL's request structure: callsign 20 bytes, name 60, address
// lines, city, state and country 80, postal code 20 (tqsllib.h:48-54). An
// over-long value is an error. The email limit is 128 bytes. TrustedQSL's
// buffer holds 180 (tqsllib.h:55), but for an email of 129 to 180 bytes it
// writes a request whose CSR has no email, because OpenSSL refuses the entry
// and the failure is ignored (openssl_cert.cpp:675-677). BuildRequest returns
// an error for such an email. The TQSL_IDENT text is limited to 199 bytes,
// the size of TrustedQSL's buffer (openssl_cert.cpp:508).
//
// TQSL_CRQ_SIGNATURE_CERT_SERIAL holds the signer's serial in full.
// TrustedQSL writes -1 for a serial that does not fit a C long, because it
// does not check the error value of ASN1_INTEGER_get (openssl_cert.cpp:711).
//
// The signer's issuer, written to TQSL_CRQ_SIGNATURE_CERT_ISSUER, is OpenSSL's
// one-line form. go-gabbi's table of short names holds CN, SN, serialNumber, C,
// L, ST, street, O, OU, title, postalCode, GN, initials, dnQualifier, UID, DC,
// emailAddress and AROcallsign. An attribute type that OpenSSL has a short
// name for and the table lacks, such as businessCategory or description, is
// written as its dotted OID, so an issuer that holds one gives text that
// differs from TrustedQSL's. The ARRL CA certificates in testdata/ca hold only
// types in the table. The superseded check in [Sign] builds the same text and
// is affected the same way.
//
// The CSR subject holds a non-ASCII name the way TrustedQSL writes it: the
// name's UTF-8 bytes are encoded a second time as Latin-1 text
// (openssl_cert.cpp:672-674). TQSL_CRQ_NAME keeps the name as given.
//
// The caller's interface has to do what TrustedQSL's application does around
// the library:
//   - Check the renewal window with [Certificate.Renewable]
//     (apps/tqsl.cpp:7501-7514).
//   - Apply the stored status and supersession of the old certificate, which
//     [Certificate.Renewable] cannot see; its documentation has the detail.
//   - Require a signer for a US 1x1 callsign and for a portable callsign, and
//     an end date for a 1x1 callsign (crqwiz.cpp:1576-1608, 1859-1875).
//   - Check for overlapping certificates and pending requests
//     (crqwiz.cpp:1613-1714).
//
// BuildRequest also makes the checks below, which tqsl_createCertRequest does
// not. Where a line is given, TrustedQSL's wizard makes a check of that kind;
// where none is, TrustedQSL's library has no such check.
//   - The email passes the wizard's test (crqwiz.cpp:2008-2010), which is
//     stricter than the library's (openssl_cert.cpp:571-576), and is ASCII.
//   - The callsign is upper-cased (crqwiz.cpp:1575) and passes the QSO
//     callsign check; the wizard has a similar one (crqwiz.cpp:1352-1386).
//   - Request dates fall within the DXCC entity's validity dates, and an open
//     end becomes the entity's end date when it has one (crqwiz.cpp:1539-1572).
//   - Entity NONE (DXCC 0) needs a signed request (crqwiz.cpp:1841-1849).
//   - The DXCC entity is listed in the configuration and not negative; the
//     wizard refuses an unselected or negative one (crqwiz.cpp:1483-1486).
//   - A renewal's callsign equals its signer's.
//   - A new request has no signer.
//   - Text holds no NUL byte and is valid UTF-8.
//   - A signer's serial is not negative and its issuer can be printed.
//
// random must be non-nil. It is passed to Go's crypto functions and the
// external signer. Since Go 1.26, crypto functions normally ignore custom
// readers and use a secure global source; their behavior depends on Go's
// cryptocustomrand setting. Do not rely on deterministic key generation.
// Under GODEBUG=fips140=only, Go refuses RSA-1024 keys and SHA-1 signatures,
// so BuildRequest fails with an error that does not wrap [ErrInvalidRequest].
func BuildRequest(cfg *Config, req Request, id Ident, random io.Reader) ([]byte, *rsa.PrivateKey, error) {
	if cfg == nil || isNilRequestValue(random) {
		return nil, nil, fmt.Errorf("%w: nil config or random reader", ErrInvalidRequest)
	}
	if err := checkIdent(id); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrInvalidRequest, err)
	}
	program, version := resolveIdent(id)
	major, minor := cfg.Version()
	ident := fmt.Sprintf("%s: %s, Lib: V%s, Config: %d.%d", program, version, tqslLibVersion, major, minor)
	if len(ident) > requestIdentMax {
		return nil, nil, fmt.Errorf("%w: %w: TQSL_IDENT text is %d bytes, the limit is %d",
			ErrInvalidRequest, ErrInvalidIdent, len(ident), requestIdentMax)
	}
	var err error
	req, err = validateRequest(cfg, req)
	if err != nil {
		return nil, nil, err
	}
	key, err := rsa.GenerateKey(random, 1024)
	if err != nil {
		return nil, nil, fmt.Errorf("gabbi: generate request key: %w", err)
	}
	subject := pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
		{Type: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 12348, 1, 1}, Value: latin1String(req.Callsign)},
		{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: latin1String(req.Name)},
		{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: asn1.RawValue{Tag: asn1.TagIA5String, Bytes: []byte(req.Email)}},
	}}
	der, err := x509.CreateCertificateRequest(random, &x509.CertificateRequest{Subject: subject, SignatureAlgorithm: x509.SHA256WithRSA}, key)
	if err != nil {
		return nil, nil, fmt.Errorf("gabbi: create certificate request: %w", err)
	}
	marker := [...]string{"TQSL_CRQ_NEW", "TQSL_CRQ_RENEWAL", "TQSL_CRQ_ADDITIONAL"}[req.Kind]
	name, unit := cfg.Provider()
	var b strings.Builder
	b.WriteString("\ntQSL certificate request\n\n<eoh>\n\n")
	write := func(name, value string) {
		if value == "" {
			b.WriteString("<" + name + ":0>")
		} else {
			b.WriteString(field(name, 0, value))
		}
		b.WriteString("\n\n")
	}
	write("TQSL_IDENT", ident)
	b.WriteString("<" + marker + ">\n\n")
	for _, f := range []struct{ name, value string }{
		{"PROVIDER", requestTrim(name)}, {"PROVIDER_UNIT", requestTrim(unit)}, {"EMAIL", req.Email}, {"NAME", req.Name},
		{"ADDRESS1", req.Address1}, {"ADDRESS2", req.Address2}, {"CITY", req.City}, {"STATE", req.State},
		{"POSTAL", req.Postal}, {"COUNTRY", req.Country}, {"DXCC_ENTITY", strconv.Itoa(req.DXCC)}, {"QSO_NOT_BEFORE", req.QSONotBefore.String()},
	} {
		write("TQSL_CRQ_"+f.name, f.value)
	}
	if !req.QSONotAfter.IsZero() {
		write("TQSL_CRQ_QSO_NOT_AFTER", req.QSONotAfter.String())
	}
	write("TQSL_CRQ_REQUEST", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})))
	if req.Kind != NewRequest {
		digest := sha1.Sum(der)
		sig, err := req.Signer.Signer.Sign(random, digest[:], crypto.SHA1)
		if err != nil {
			return nil, nil, fmt.Errorf("gabbi: sign certificate request: %w", err)
		}
		pub := req.Signer.Cert.X509.PublicKey.(*rsa.PublicKey)
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA1, digest[:], sig); err != nil {
			return nil, nil, fmt.Errorf("gabbi: invalid request signature: %w", err)
		}
		write("TQSL_CRQ_SIGNATURE", base64Lines(sig))
		write("TQSL_CRQ_SIGNATURE_CERT_ISSUER", onelineName(req.Signer.Cert.X509.RawIssuer))
		// TrustedQSL prints ASN1_INTEGER_get as %ld (openssl_cert.cpp:711)
		// and ignores its error value, so a serial that does not fit a C
		// long becomes -1. That is a defect; the full decimal serial is kept.
		write("TQSL_CRQ_SIGNATURE_CERT_SERIAL", req.Signer.Cert.X509.SerialNumber.String())
	}
	b.WriteString("<eor>\n\n")
	return []byte(b.String()), key, nil
}

// latin1String returns s as a UTF8String the way OpenSSL builds it from
// MBSTRING_ASC input: each byte of s is read as a Latin-1 character.
// TrustedQSL passes UTF-8 text this way (openssl_cert.cpp:669-674), so a
// non-ASCII name is encoded twice in the CSR subject, as its fixtures show.
func latin1String(s string) asn1.RawValue {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		b = utf8.AppendRune(b, rune(s[i]))
	}
	return asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: b}
}

// Renewable reports whether TrustedQSL's date rule allows renewing c at now:
// c has not expired on the UTC date of now, or fewer than window days have
// passed since its expiry date. Both dates are UTC calendar dates, so a
// certificate that expires today is not expired. A certificate that expired
// exactly window days ago is not renewable, and with a window of 0 or less
// only an unexpired certificate is. [DefaultRenewalWindow] is TrustedQSL's
// default. It returns false for a nil c or one without an X509 certificate.
//
// This is the date test of tqsl_isCertificateRenewable
// (openssl_cert.cpp:932-936, 977-982). TrustedQSL also consults a certificate
// store this library does not have: a superseded certificate is never
// renewable (:927-930), and the stored status and key-only flag change the
// result (:864-876, 939-952). The caller must apply those. [BuildRequest]
// does not call Renewable.
func (c *Certificate) Renewable(now time.Time, window int) bool {
	if c == nil || c.X509 == nil {
		return false
	}
	expiry, today := DateOf(c.X509.NotAfter), DateOf(now)
	return expiry.Compare(today) >= 0 || subtractDates(expiry, today) < window
}

// subtractDates returns the days from a to b, negative when b is earlier, as
// tqsl_subtractDates does (tqsllib.cpp:917-948). Days are counted on the
// proleptic Gregorian calendar.
func subtractDates(a, b Date) int {
	day := func(d Date) int64 { return time.Date(d.Year, d.Month, d.Day, 0, 0, 0, 0, time.UTC).Unix() / 86400 }
	return int(day(b) - day(a))
}

func isNilRequestValue(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return r.IsNil()
	}
	return false
}

func requestTrim(s string) string {
	s = strings.Trim(s, cSpaces)
	var b strings.Builder
	space := false
	for i := 0; i < len(s); i++ {
		if isCSpace(s[i]) {
			if !space {
				b.WriteByte(' ')
			}
			space = true
		} else {
			b.WriteByte(s[i])
			space = false
		}
	}
	return b.String()
}

func validateRequest(cfg *Config, r Request) (Request, error) {
	values := []*string{&r.Callsign, &r.Name, &r.Email, &r.Address1, &r.Address2, &r.City, &r.State, &r.Postal, &r.Country}
	for _, value := range values {
		if !utf8.ValidString(*value) || strings.ContainsRune(*value, 0) {
			return r, fmt.Errorf("%w: invalid text", ErrInvalidRequest)
		}
		*value = requestTrim(*value)
	}
	r.Callsign = asciiUpper(r.Callsign)
	for _, f := range []struct{ value, label string }{
		{r.Name, "Name"},
		{r.Callsign, "Call Sign"},
		{r.Address1, "Address"},
		{r.City, "City"},
		{r.Country, "Country"},
		{r.Email, "Email address"},
	} {
		if f.value == "" {
			return r, fmt.Errorf("%w: Missing parameter: %s", ErrInvalidRequest, f.label)
		}
	}
	if r.Kind < NewRequest || r.Kind > Additional {
		return r, fmt.Errorf("%w: unknown request kind", ErrInvalidRequest)
	}
	for _, f := range [...]struct {
		label string
		value string
		max   int
	}{
		{"Callsign", r.Callsign, 20},
		{"Name", r.Name, 60},
		{"Address1", r.Address1, 80},
		{"Address2", r.Address2, 80},
		{"City", r.City, 80},
		{"State", r.State, 80},
		{"Postal", r.Postal, 20},
		{"Country", r.Country, 80},
		{"Email", r.Email, requestEmailMax},
	} {
		if len(f.value) > f.max {
			return r, fmt.Errorf("%w: %s is %d bytes, the limit is %d", ErrInvalidRequest, f.label, len(f.value), f.max)
		}
	}
	if !checkCallSign(r.Callsign) {
		return r, fmt.Errorf("%w: invalid callsign", ErrInvalidRequest)
	}
	at, dot := strings.IndexByte(r.Email, '@'), strings.LastIndexByte(r.Email, '.')
	if at < 1 || dot < at+2 || dot >= len(r.Email)-1 {
		return r, fmt.Errorf("%w: invalid email", ErrInvalidRequest)
	}
	for i := 0; i < len(r.Email); i++ {
		if r.Email[i] >= 128 {
			return r, fmt.Errorf("%w: email must be IA5", ErrInvalidRequest)
		}
	}
	entity, ok := cfg.dxcc(r.DXCC)
	if !ok || r.DXCC < 0 {
		return r, fmt.Errorf("%w: invalid DXCC entity", ErrInvalidRequest)
	}
	if !r.QSONotBefore.valid() || !r.QSONotAfter.IsZero() && (!r.QSONotAfter.valid() || r.QSONotAfter.Compare(r.QSONotBefore) < 0) {
		return r, fmt.Errorf("%w: invalid QSO date range", ErrInvalidRequest)
	}
	// init_dxcc defaults a missing or invalid start to 1945-11-15 and an
	// invalid end to the null date (location.cpp:919-936).
	start := Date{1945, time.November, 15}
	if d, err := ParseDate(entity.valid); err == nil {
		start = d
	}
	end, _ := ParseDate(entity.invalid)
	if r.QSONotBefore.Compare(start) < 0 || !end.IsZero() && r.QSONotBefore.Compare(end) > 0 {
		return r, fmt.Errorf("%w: QSO start date outside DXCC validity", ErrInvalidRequest)
	}
	if r.QSONotAfter.IsZero() {
		r.QSONotAfter = end
	} else if r.QSONotAfter.Compare(start) < 0 || !end.IsZero() && r.QSONotAfter.Compare(end) > 0 {
		return r, fmt.Errorf("%w: QSO end date outside DXCC validity", ErrInvalidRequest)
	}
	if r.DXCC == 0 && r.Kind == NewRequest {
		return r, fmt.Errorf("%w: DXCC NONE requires a signed request", ErrInvalidRequest)
	}
	if r.Kind == NewRequest {
		if r.Signer != nil {
			return r, fmt.Errorf("%w: new request has signer", ErrInvalidRequest)
		}
		return r, nil
	}
	if r.Signer == nil || isNilRequestValue(r.Signer.Signer) {
		return r, fmt.Errorf("%w: missing signer", ErrInvalidRequest)
	}
	if k, ok := r.Signer.Signer.(*rsa.PrivateKey); ok {
		if err := k.Validate(); err != nil {
			return r, fmt.Errorf("%w: invalid signer key", ErrInvalidRequest)
		}
	}
	c := r.Signer.Cert
	if c == nil || c.X509 == nil {
		return r, fmt.Errorf("%w: missing signer certificate", ErrInvalidRequest)
	}
	pub, ok := c.X509.PublicKey.(*rsa.PublicKey)
	if !ok || pub == nil || pub.N == nil || pub.N.Sign() <= 0 || pub.E < 3 || pub.E%2 == 0 {
		return r, fmt.Errorf("%w: invalid signer public key", ErrInvalidRequest)
	}
	if err := checkCredential(c, r.Signer.Signer); err != nil {
		return r, fmt.Errorf("%w: signer: %w", ErrInvalidRequest, err)
	}
	if c.X509.SerialNumber == nil || c.X509.SerialNumber.Sign() < 0 || onelineName(c.X509.RawIssuer) == "" {
		return r, fmt.Errorf("%w: invalid signer certificate issuer or serial", ErrInvalidRequest)
	}
	if r.Kind == Renewal {
		if !strings.EqualFold(r.Callsign, c.Callsign) {
			return r, fmt.Errorf("%w: renewal callsign does not match signer", ErrInvalidRequest)
		}
	}
	return r, nil
}
