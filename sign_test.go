package gabbi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"maps"
	"math"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// Line numbers in comments refer to TrustedQSL at commit 9b30153 (2.8.8):
// https://sourceforge.net/p/trustedqsl/tqsl/ci/9b301538a7b8b2766917ef23d344840686138e1f/tree/
// Files cited: src/tqslconvert.cpp, src/openssl_cert.cpp and apps/tqsl.cpp.

// mapStore is an in-memory DupeStore that logs every call.
type mapStore struct {
	m      map[string]string
	calls  []string
	getErr error
	putErr error
	delErr error
}

func newMapStore() *mapStore { return &mapStore{m: map[string]string{}} }

func (s *mapStore) Get(_ context.Context, key string) (string, bool, error) {
	s.calls = append(s.calls, "get "+key)
	if s.getErr != nil {
		return "", false, s.getErr
	}
	v, ok := s.m[key]
	return v, ok, nil
}

func (s *mapStore) Put(_ context.Context, key, details string) error {
	s.calls = append(s.calls, "put "+key+"="+details)
	if s.putErr != nil {
		return s.putErr
	}
	s.m[key] = details
	return nil
}

func (s *mapStore) Delete(_ context.Context, key string) error {
	s.calls = append(s.calls, "del "+key)
	if s.delErr != nil {
		return s.delErr
	}
	delete(s.m, key)
	return nil
}

// Expected values for usStation and writerQSO("W1AW", 1), built by hand
// from the sources rather than from this package's functions.
const (
	// StationDetails: "NAME: value" for each non-empty tSTATION sigspec
	// field, joined by ", " (location.cpp:880-883).
	testDetails = "CQZ: 4, GRIDSQUARE: EM10DH, ITUZ: 7, US_COUNTY: Travis, US_STATE: TX"
	// Dupe key: certificate callsign + trimmed tCONTACT values, not
	// uppercased (tqslconvert.cpp:1836-1839).
	testKey1 = "KF0TST20MW1AW14.250SSB2026-11-0115:30:00Z"
	// Sign data: uppercased station then contact values
	// (location.cpp:754-886, 3762-3829).
	testSignData1 = "4EM10DH7TRAVISTX20MW1AW14.250SSB2026-11-0115:30:00Z"
)

// testLegacyKey is the old-style key: sign data + BN_bn2hex of the serial
// (tqslconvert.cpp:1833-1835).
func testLegacyKey(c Credential) string {
	return testSignData1 + strings.ToUpper(hex.EncodeToString(c.Cert.X509.SerialNumber.Bytes()))
}

func runSign(t *testing.T, creds []Credential, st Station, qsos []QSO, opt SignOptions) ([]byte, Report, error) {
	t.Helper()
	var buf bytes.Buffer
	rep, err := Sign(context.Background(), &buf, loadTestConfig(t, "config-11.35.xml"), creds, st, slices.Values(qsos), opt)
	return buf.Bytes(), rep, err
}

func testIdent() Ident { return Ident{Program: "test", Version: "1.0"} }

func countType(rs []gRecord, typ string) int {
	n := 0
	for _, r := range rs {
		if r.Type == typ {
			n++
		}
	}
	return n
}

// certsIn returns the DER of every tCERT in the output.
func certsIn(t *testing.T, rs []gRecord) [][]byte {
	t.Helper()
	var out [][]byte
	for _, r := range rs {
		if r.Type != "tCERT" {
			continue
		}
		v, _ := r.get("CERTIFICATE")
		der, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(v, "\n", ""))
		if err != nil {
			t.Fatalf("tCERT CERTIFICATE: %v", err)
		}
		out = append(out, der)
	}
	return out
}

func wantOutcomes(t *testing.T, rep Report, want ...Outcome) {
	t.Helper()
	var got []Outcome
	for i, r := range rep.Results {
		if r.Index != i {
			t.Errorf("Results[%d].Index = %d", i, r.Index)
		}
		got = append(got, r.Outcome)
	}
	if !slices.Equal(got, want) {
		t.Fatalf("outcomes = %v, want %v", got, want)
	}
}

func dayQSO(y int, m time.Month, d int) QSO {
	q := writerQSO("W1AW", 1)
	q.Time = time.Date(y, m, d, 12, 0, 0, 0, time.UTC)
	return q
}

func TestSignSelectsCert(t *testing.T) {
	// find_matching_cert (tqslconvert.cpp:571-599): call ignoring case,
	// DXCC exact, then the first cert whose QSO range holds the date,
	// inclusive at both ends.
	f1 := defaultTestCertFields()
	f1.QSONotBefore, f1.QSONotAfter = "2020-01-01", "2024-12-31"
	f2 := defaultTestCertFields()
	f2.QSONotBefore, f2.QSONotAfter = "2024-06-01", "2029-12-31"
	c1, c2 := newTestCredentialWith(t, f1), newTestCredentialWith(t, f2)

	for _, tt := range []struct {
		name string
		q    QSO
		want Credential
	}{
		{"2025 QSO uses cred 2", dayQSO(2025, 3, 1), c2},
		{"2023 QSO uses cred 1", dayQSO(2023, 3, 1), c1},
		{"overlap picks the first in order", dayQSO(2024, 7, 1), c1},
		{"last day of cred 1 is inclusive", dayQSO(2024, 12, 31), c1},
		{"first day of cred 2 is inclusive", dayQSO(2025, 1, 1), c2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			out, rep, err := runSign(t, []Credential{c1, c2}, usStation(), []QSO{tt.q}, SignOptions{Ident: testIdent()})
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			wantOutcomes(t, rep, Signed)
			certs := certsIn(t, parseGAbbI(t, out))
			if len(certs) != 1 || !bytes.Equal(certs[0], tt.want.Cert.X509.Raw) {
				t.Errorf("signed with the wrong certificate")
			}
		})
	}

	t.Run("lower-case station call matches", func(t *testing.T) {
		st := usStation()
		st.Call = "kf0tst" // strcasecmp, tqslconvert.cpp:581
		_, rep, err := runSign(t, []Credential{c1, c2}, st, []QSO{dayQSO(2025, 3, 1)}, SignOptions{})
		if err != nil {
			t.Fatalf("Sign: %v (%v)", err, rep.Results)
		}
	})

	t.Run("no QSONotAfter is skipped", func(t *testing.T) {
		// tqslconvert.cpp:592-593: continue when the date is missing.
		f := defaultTestCertFields()
		f.QSONotAfter = ""
		open := newTestCredentialWith(t, f)
		out, rep, err := runSign(t, []Credential{open, c2}, usStation(), []QSO{dayQSO(2025, 3, 1)}, SignOptions{})
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		wantOutcomes(t, rep, Signed)
		if certs := certsIn(t, parseGAbbI(t, out)); !bytes.Equal(certs[0], c2.Cert.X509.Raw) {
			t.Error("cert without QSONotAfter was used")
		}
		// Alone, it counts as found, so the error is a date mismatch
		// (anyfound is set before the date checks, 587-593, 1551-1554).
		_, rep, err = runSign(t, []Credential{open}, usStation(), []QSO{dayQSO(2025, 3, 1)}, SignOptions{})
		if !errors.Is(err, ErrNoQSOs) {
			t.Fatalf("err = %v, want ErrNoQSOs", err)
		}
		if !errors.Is(rep.Results[0].Err, ErrDateRange) {
			t.Errorf("Result.Err = %v, want ErrDateRange", rep.Results[0].Err)
		}
	})

	t.Run("call matches but no date gives ErrDateRange", func(t *testing.T) {
		// TQSL_CERT_DATE_MISMATCH (tqslconvert.cpp:1551-1554).
		_, rep, err := runSign(t, []Credential{c1, c2}, usStation(), []QSO{dayQSO(2019, 1, 1)}, SignOptions{})
		if !errors.Is(err, ErrNoQSOs) {
			t.Fatalf("err = %v, want ErrNoQSOs", err)
		}
		wantOutcomes(t, rep, Failed)
		var qe *QSOError
		if !errors.As(rep.Results[0].Err, &qe) || !errors.Is(qe, ErrDateRange) || qe.Index != 0 || qe.Field != "QSO_DATE" {
			t.Errorf("Result.Err = %#v, want a QSOError at index 0, QSO_DATE, ErrDateRange", rep.Results[0].Err)
		}
	})

	t.Run("no call match gives ErrCertMismatch", func(t *testing.T) {
		// TQSL_CERT_NOT_FOUND (tqslconvert.cpp:1550).
		for _, st := range []Station{
			func() Station { s := usStation(); s.Call = "W1XYZ"; return s }(),
			func() Station { s := usStation(); s.DXCC = 1; return s }(),
		} {
			_, rep, _ := runSign(t, []Credential{c1, c2}, st, []QSO{dayQSO(2025, 3, 1)}, SignOptions{})
			wantOutcomes(t, rep, Failed)
			if err := rep.Results[0].Err; !errors.Is(err, ErrCertMismatch) || errors.Is(err, ErrDateRange) {
				t.Errorf("Result.Err = %v, want ErrCertMismatch only", err)
			}
		}
	})
}

// newARRLNamedCA returns a self-signed CA whose subject, written in
// OpenSSL's one-line form, is the issuer in the supersededCertificate value
// of a real ARRL certificate, with emailAddress where ARRL writes Email.
func newARRLNamedCA(t *testing.T) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key := newTestKeyBits(t, 2048)
	atv := func(oid asn1.ObjectIdentifier, tag int, v string) []pkix.AttributeTypeAndValue {
		return []pkix.AttributeTypeAndValue{{Type: oid, Value: asn1.RawValue{Tag: tag, Bytes: []byte(v)}}}
	}
	rdns := pkix.RDNSequence{
		atv(asn1.ObjectIdentifier{2, 5, 4, 6}, asn1.TagPrintableString, "US"),
		atv(asn1.ObjectIdentifier{2, 5, 4, 8}, asn1.TagPrintableString, "CT"),
		atv(asn1.ObjectIdentifier{2, 5, 4, 7}, asn1.TagPrintableString, "Newington"),
		atv(asn1.ObjectIdentifier{2, 5, 4, 10}, asn1.TagPrintableString, "American Radio Relay League"),
		atv(asn1.ObjectIdentifier{2, 5, 4, 11}, asn1.TagPrintableString, "Logbook of the World"),
		atv(asn1.ObjectIdentifier{2, 5, 4, 3}, asn1.TagPrintableString, "Logbook of the World Production CA"),
		atv(asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 25}, asn1.TagIA5String, "arrl.org"),
		atv(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, asn1.TagIA5String, "lotw@arrl.org"),
	}
	raw, err := asn1.Marshal(rdns)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          testSerial(t),
		RawSubject:            raw,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c, key
}

func credFromCA(t *testing.T, ca *x509.Certificate, caKey *rsa.PrivateKey, f testCertFields) Credential {
	t.Helper()
	key := newTestKey(t)
	c, err := ParseCertificate(newTestCert(t, ca, caKey, key.Public(), f))
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	cred, err := NewCredential(c, key)
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

func TestSignSupersededSkipped(t *testing.T) {
	// get_certlist drops a cert another cert's supercededCertificate
	// names (openssl_cert.cpp:3843-3846, 1034-1071). ARRL writes
	// "/Email=", and TQSL also tries "/emailAddress=" (1042-1052) against
	// X509_NAME_oneline of the issuer (1057).
	ca, caKey := newARRLNamedCA(t)
	f := defaultTestCertFields()
	f.Supersedes = ""
	old := credFromCA(t, ca, caKey, f)
	serial := old.Cert.X509.SerialNumber.String()

	for _, tt := range []struct {
		name       string
		supersedes string
		wantOld    bool
	}{
		{"named with ARRL's Email form", testSupersededIssuer + ";" + serial, false},
		{"other issuer", "/C=US/O=Someone Else/CN=Other CA;" + serial, true},
		{"other serial", testSupersededIssuer + ";1" + serial, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			nf := defaultTestCertFields()
			nf.Supersedes = tt.supersedes
			newer := credFromCA(t, ca, caKey, nf)
			out, _, err := runSign(t, []Credential{old, newer}, usStation(), []QSO{writerQSO("W1AW", 1)}, SignOptions{})
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			want := newer
			if tt.wantOld {
				want = old
			}
			if certs := certsIn(t, parseGAbbI(t, out)); !bytes.Equal(certs[0], want.Cert.X509.Raw) {
				t.Errorf("signed with the wrong certificate (want old = %v)", tt.wantOld)
			}
		})
	}
}

// TestSupersededComparesLikeTrustedQSL checks supersededBy against
// tqsl_isCertificateSuperceded (openssl_cert.cpp:991-1075). TrustedQSL puts
// each supercededCertificate value from its certificate store in a set, as
// read and with its first "/Email" changed to "/emailAddress"
// (1037-1053), and the certificate is superseded when
// X509_NAME_oneline(issuer) + ";" + "%ld" of ASN1_INTEGER_get(serial) is in
// that set (1057-1068). The store holds the certificate itself, so a value
// naming its own certificate counts. One difference is deliberate: TrustedQSL
// takes the serial from ASN1_INTEGER_get (1826) and prints it with %ld
// (1064-1066) without checking for its -1 error result. Run on OpenSSL 3.6.5
// in the TrustedQSL 2.8.8 image, ASN1_INTEGER_get gave 9223372036854775807
// for that serial and -1 for 9223372036854775808. go-gabbi compares the full
// decimal serial instead.
func TestSupersededComparesLikeTrustedQSL(t *testing.T) {
	name := func(t *testing.T, rdns pkix.RDNSequence) []byte {
		t.Helper()
		raw, err := asn1.Marshal(rdns)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	cn := func(v string) []pkix.AttributeTypeAndValue {
		return []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: v}}
	}
	arrl, _ := newARRLNamedCA(t)
	slash := name(t, pkix.RDNSequence{cn("A/B+C")})
	email := func(v string) []pkix.AttributeTypeAndValue {
		return []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: v}}
	}
	twoEmails := name(t, pkix.RDNSequence{email("a"), email("b")})
	long := name(t, pkix.RDNSequence{cn(strings.Repeat("a", 200)), cn(strings.Repeat("b", 100))})
	tooBig := new(big.Int).Lsh(big.NewInt(1), 63)
	bits160 := new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 159), big.NewInt(1))
	const arrlEmail = "/C=US/ST=CT/L=Newington/O=American Radio Relay League/OU=Logbook of the World/" +
		"CN=Logbook of the World Production CA/DC=arrl.org/Email=lotw@arrl.org"
	const arrlOneline = "/C=US/ST=CT/L=Newington/O=American Radio Relay League/OU=Logbook of the World/" +
		"CN=Logbook of the World Production CA/DC=arrl.org/emailAddress=lotw@arrl.org"

	tests := []struct {
		name   string
		issuer []byte
		serial *big.Int
		raw    string
		want   bool
	}{
		{"ARRL's /Email form", arrl.RawSubject, big.NewInt(724071), arrlEmail + ";724071", true},
		{"OpenSSL's /emailAddress form", arrl.RawSubject, big.NewInt(724071), arrlOneline + ";724071", true},
		{"other serial", arrl.RawSubject, big.NewInt(724071), arrlEmail + ";724072", false},
		{"leading zero", arrl.RawSubject, big.NewInt(724071), arrlEmail + ";0724071", false},
		{"trailing space", arrl.RawSubject, big.NewInt(724071), arrlEmail + ";724071 ", false},
		{"trailing CRLF", arrl.RawSubject, big.NewInt(724071), arrlEmail + ";724071\r\n", false},
		// string sup = buf stops at a NUL (1039-1040).
		{"NUL ends the value", arrl.RawSubject, big.NewInt(724071), arrlEmail + ";724071\x00junk", true},
		{"first /Email replaced", twoEmails, big.NewInt(7), "/Email=a/emailAddress=b;7", true},
		{"second /Email not replaced", twoEmails, big.NewInt(7), "/Email=a/Email=b;7", false},
		{"escaped slash and plus", slash, big.NewInt(7), `/CN=A\/B\+C;7`, true},
		{"unescaped slash and plus", slash, big.NewInt(7), "/CN=A/B+C;7", false},
		// X509_NAME_oneline stops before the entry that does not fit the
		// 256-byte buffer (x509_obj.c; testdata/oneline/openssl.txt).
		{"issuer cut at 255 characters", long, big.NewInt(7), "/CN=" + strings.Repeat("a", 200) + ";7", true},
		{"whole over-long issuer", long, big.NewInt(7), "/CN=" + strings.Repeat("a", 200) + "/CN=" + strings.Repeat("b", 100) + ";7", false},
		{"largest long", arrl.RawSubject, big.NewInt(math.MaxInt64), arrlEmail + ";9223372036854775807", true},
		// TrustedQSL compares ";-1" for the next four serials, so it does
		// not supersede on the full serial and does on -1 (1826, 1064-1066).
		{"2^63 named in full", arrl.RawSubject, tooBig, arrlEmail + ";9223372036854775808", true},
		{"2^63 named as -1", arrl.RawSubject, tooBig, arrlEmail + ";-1", false},
		{"160-bit serial named in full", arrl.RawSubject, bits160, arrlEmail + ";" + bits160.String(), true},
		{"160-bit serial named as -1", arrl.RawSubject, bits160, arrlEmail + ";-1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			old := &Certificate{X509: &x509.Certificate{RawIssuer: tt.issuer, SerialNumber: tt.serial}}
			newer := &Certificate{X509: &x509.Certificate{}, Supersedes: &Superseded{Raw: tt.raw}}
			creds := []Credential{{Cert: old}, {Cert: newer}}
			if got := supersededBy(old, creds); got != tt.want {
				t.Errorf("supersededBy = %v, want %v (issuer %q)", got, tt.want, onelineName(tt.issuer))
			}
		})
	}

	t.Run("names itself", func(t *testing.T) {
		self := &Certificate{
			X509:       &x509.Certificate{RawIssuer: arrl.RawSubject, SerialNumber: big.NewInt(5)},
			Supersedes: &Superseded{Raw: arrlEmail + ";5"},
		}
		if !supersededBy(self, []Credential{{Cert: self}}) {
			t.Error("a certificate whose extension names itself is not superseded")
		}
	})
}

// TestSupersededEmptyIssuer checks the two ways an issuer can print as ""
// with ";5" as another certificate's extension value. TrustedQSL compares
// "" + ";5" (openssl_cert.cpp:1057-1068). For an empty name, which OpenSSL
// decodes, that supersedes serial 5, in TrustedQSL and here. For a name
// OpenSSL cannot decode, d2i_X509 fails and TrustedQSL never has the
// certificate, so ParseCertificate refuses it and no credential exists for
// ";5" to match.
func TestSupersededEmptyIssuer(t *testing.T) {
	empty, out := onelineOracleName(t, "empty name")
	if out != "" {
		t.Fatalf("oracle row empty name = %q, want empty", out)
	}
	c, err := ParseCertificate(certWithNames(t, empty, nil, 5))
	if err != nil {
		t.Fatalf("ParseCertificate with an empty issuer: %v", err)
	}
	newer := &Certificate{X509: &x509.Certificate{}, Supersedes: &Superseded{Raw: ";5"}}
	if !supersededBy(c, []Credential{{Cert: c}, {Cert: newer}}) {
		t.Error("empty issuer, serial 5: not superseded by \";5\"")
	}

	integer, _ := onelineOracleName(t, "INTEGER 5")
	if _, err := ParseCertificate(certWithNames(t, integer, nil, 5)); !errors.Is(err, ErrNoCertificate) {
		t.Errorf("undecodable issuer, serial 5: ParseCertificate = %v, want ErrNoCertificate", err)
	}
}

func TestSignExpiredSkipped(t *testing.T) {
	// tqsl_isCertificateExpired: expired when the notAfter date is before
	// today's UTC date, by date alone (openssl_cert.cpp:878-904).
	today := time.Now().UTC().Truncate(24 * time.Hour)
	good := newTestCredential(t)
	for _, tt := range []struct {
		name     string
		notAfter time.Time
		now      time.Time
		expired  bool
	}{
		{"expired yesterday", today.Add(-time.Minute), today.Add(time.Minute), true},
		{"expires later today", today.Add(time.Minute), today.Add(23 * time.Hour), false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := defaultTestCertFields()
			f.NotAfter = tt.notAfter
			cand := newTestCredentialWith(t, f)
			out, _, err := runSign(t, []Credential{cand, good}, usStation(), []QSO{writerQSO("W1AW", 1)}, SignOptions{Now: tt.now})
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			want := cand
			if tt.expired {
				want = good
			}
			if certs := certsIn(t, parseGAbbI(t, out)); !bytes.Equal(certs[0], want.Cert.X509.Raw) {
				t.Errorf("signed with the wrong certificate (expired = %v)", tt.expired)
			}
		})
	}

	t.Run("only an expired cert", func(t *testing.T) {
		// get_certlist leaves it out, so nothing is found:
		// TQSL_CERT_NOT_FOUND (tqslconvert.cpp:1550).
		f := defaultTestCertFields()
		f.NotAfter = today.Add(-time.Minute)
		_, rep, err := runSign(t, []Credential{newTestCredentialWith(t, f)}, usStation(),
			[]QSO{writerQSO("W1AW", 1)}, SignOptions{Now: today.Add(time.Minute)})
		if !errors.Is(err, ErrNoQSOs) {
			t.Fatalf("err = %v, want ErrNoQSOs", err)
		}
		e := rep.Results[0].Err
		if !errors.Is(e, ErrCertMismatch) || !errors.Is(e, ErrExpired) {
			t.Errorf("Result.Err = %v, want ErrCertMismatch and ErrExpired", e)
		}
	})
}

func TestSignDateFilter(t *testing.T) {
	// User date filter (tqslconvert.cpp:1374-1388), inclusive, counted
	// as out of range and skipped silently (apps/tqsl.cpp:2433-2437).
	cred := newTestCredential(t)
	d := Date{2026, time.November, 1}
	for _, tt := range []struct {
		name     string
		from, to Date
		want     Outcome
	}{
		{"no filter", Date{}, Date{}, Signed},
		{"from = to = QSO date", d, d, Signed},
		{"before from", Date{2026, time.November, 2}, Date{}, OutOfRange},
		{"after to", Date{}, Date{2026, time.October, 31}, OutOfRange},
		{"from only, inside", Date{2026, time.October, 31}, Date{}, Signed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, rep, _ := runSign(t, []Credential{cred}, usStation(), []QSO{writerQSO("W1AW", 1)},
				SignOptions{From: tt.from, To: tt.to, Action: Abort})
			wantOutcomes(t, rep, tt.want)
			if tt.want == OutOfRange {
				if rep.OutOfRange != 1 || !errors.Is(rep.Results[0].Err, ErrDateRange) {
					t.Errorf("report = %+v", rep)
				}
			}
		})
	}
}

func TestSignOutOfRangeEmitsOnlyIdent(t *testing.T) {
	cred := newTestCredential(t)
	store := newMapStore()
	bad := writerQSO("W1AW", 1)
	bad.Band = "99M" // invalid, but the band check (1438) comes after the filter (1374)
	noCall := writerQSO("", 1)
	opt := SignOptions{From: Date{2027, time.January, 1}, Dupes: store, Action: Abort}
	out, rep, err := runSign(t, []Credential{cred}, usStation(), []QSO{writerQSO("W1AW", 1), bad}, opt)
	if !errors.Is(err, ErrNoQSOs) {
		t.Fatalf("err = %v, want ErrNoQSOs", err)
	}
	// TrustedQSL returns the ident for the first record it reads
	// (tqslconvert.cpp:1228-1229), before the date filter, as
	// testdata/tq8/*/daterange-filter.1.events shows. Nothing follows it.
	wantTypes(t, parseGAbbI(t, out), "TQSL_IDENT")
	wantOutcomes(t, rep, OutOfRange, OutOfRange)
	if len(store.calls) != 0 {
		t.Errorf("store calls = %v, want none", store.calls)
	}
	// No tCONTACT written: tqsl commits only when numrecs > 0
	// (apps/tqsl.cpp:2730-2779) and tqsl_endConverter rolls back
	// (tqslconvert.cpp:542-545).
	if rep.Commit {
		t.Error("Commit = true, want false")
	}

	// A missing CALL is checked before the filter (tqslconvert.cpp:1343),
	// so it is an error even out of range, and Abort stops on it.
	_, rep, err = runSign(t, []Credential{cred}, usStation(), []QSO{noCall}, opt)
	var qe *QSOError
	if !errors.As(err, &qe) || !errors.Is(err, ErrInvalidQSO) || qe.Field != "CALL" {
		t.Fatalf("err = %v, want an ErrInvalidQSO QSOError on CALL", err)
	}
	if rep.Commit {
		t.Error("Commit = true after Abort")
	}
}

// Station details with a park added, as location.cpp:880-883 builds them.
const testDetailsPark = "CQZ: 4, GRIDSQUARE: EM10DH, ITUZ: 7, US_COUNTY: Travis, US_PARK: NP04, US_STATE: TX"

func parkStation() Station {
	st := usStation()
	st.Fields["US_PARK"] = "NP04" // TX park, config.xml:7289-7292
	return st
}

// TestSignFirstRecord pins the first-record rule beyond the first-* fixtures.
// TrustedQSL returns the ident once it has read a record without a read
// error, and that record skips band inference (tqslconvert.cpp:1210-1236).
func TestSignFirstRecord(t *testing.T) {
	cred := newTestCredential(t)
	freqOnly := writerQSO("W1AW", 1)
	freqOnly.Band = ""

	t.Run("restart pass and caller value", func(t *testing.T) {
		// Each Sign call starts a new converter, so the rule applies to a
		// restart pass too. Normalize.FirstRecord from the caller is
		// ignored.
		for _, opt := range []SignOptions{
			{Restart: true},
			{Normalize: NormalizeOptions{FirstRecord: true}},
		} {
			_, rep, _ := runSign(t, []Credential{cred}, usStation(), []QSO{freqOnly, freqOnly}, opt)
			wantOutcomes(t, rep, Failed, Signed)
		}
	})

	t.Run("read errors come before the ident", func(t *testing.T) {
		// A date TrustedQSL cannot parse fails while the record is read
		// (tqslconvert.cpp:1012-1016, 1212-1218), before the required
		// fields, so it is reported even without a CALL, and the next
		// record takes the ident.
		bad := writerQSO("", 1)
		bad.Time = time.Date(0, time.January, 1, 0, 0, 0, 0, time.UTC)
		out, rep, _ := runSign(t, []Credential{cred}, usStation(), []QSO{bad}, SignOptions{})
		wantOutcomes(t, rep, Failed)
		var qe *QSOError
		if !errors.As(rep.Results[0].Err, &qe) || qe.Detail != "Invalid date format" {
			t.Errorf("Result.Err = %v, want Invalid date format", rep.Results[0].Err)
		}
		if len(out) != 0 {
			t.Errorf("wrote %d bytes, want none before the ident", len(out))
		}
	})

	t.Run("ident written for a failed first record", func(t *testing.T) {
		// tqslconvert.cpp:1228-1229 returns the ident before the CALL
		// check at 1343, as testdata/tq8/*/first-nocall.1.events shows.
		out, rep, _ := runSign(t, []Credential{cred}, usStation(), []QSO{writerQSO("", 1)}, SignOptions{})
		wantOutcomes(t, rep, Failed)
		wantTypes(t, parseGAbbI(t, out), "TQSL_IDENT")
	})
}

func TestSignDupes(t *testing.T) {
	cred := newTestCredential(t)
	serial := strings.ToUpper(hex.EncodeToString(cred.Cert.X509.SerialNumber.Bytes()))
	legacy := testLegacyKey(cred)
	// With US_PARK the sign data, and so the legacy key, changes.
	legacyPark := strings.Replace(testSignData1, "TRAVISTX", "TRAVISNP04TX", 1) + serial
	get := func(k string) string { return "get " + k }
	put := func(k, v string) string { return "put " + k + "=" + v }
	del := func(k string) string { return "del " + k }
	// The outcomes below follow TrustedQSL (tqslconvert.cpp:1842-1966). The
	// store calls and contents are go-gabbi's own on the update and legacy
	// paths (see DupeStore): there TrustedQSL's delete
	// fails (513, ignored at 1853 and 1941) and its insert is INSERT OR
	// IGNORE (484), so it never changes a row.
	// TestSignDupeStoreAgainstTrustedQSL shows both side by side.
	for _, tt := range []struct {
		name      string
		st        Station
		seed      map[string]string
		want      Outcome
		old, new  string
		wantStore map[string]string
		wantCalls []string
	}{
		{
			// Not found under either key: put(dupekey, stnloc)
			// (tqslconvert.cpp:1955-1966).
			name: "a new QSO", st: usStation(), seed: map[string]string{},
			want:      Signed,
			wantStore: map[string]string{testKey1: testDetails},
			wantCalls: []string{get(legacy), get(testKey1), put(testKey1, testDetails)},
		},
		{
			// The station gained US_PARK: the loop over the old fields
			// finds no change (1917-1933), so the QSO is signed again
			// (1940-1941, 1955-1966). go-gabbi replaces the row;
			// TrustedQSL keeps the old one (dupe-gained fixture).
			name: "c station gains a field, go-gabbi replaces the row", st: parkStation(),
			seed:      map[string]string{testKey1: testDetails},
			want:      Signed,
			wantStore: map[string]string{testKey1: testDetailsPark},
			wantCalls: []string{get(legacyPark), get(testKey1), del(testKey1), put(testKey1, testDetailsPark)},
		},
		{
			// A field in both with a new value: duplicate with both
			// details reported (1924-1937).
			name: "d gridsquare changed", st: usStation(),
			seed: map[string]string{testKey1: strings.Replace(testDetails, "EM10DH", "EM10DG", 1)},
			want: Duplicate,
			old:  strings.Replace(testDetails, "EM10DH", "EM10DG", 1), new: testDetails,
			wantStore: map[string]string{testKey1: strings.Replace(testDetails, "EM10DH", "EM10DG", 1)},
			wantCalls: []string{get(legacy), get(testKey1)},
		},
		{
			// strcasecmp(dupedata, stnloc) == 0: duplicate (1892-1895).
			// All lower case, so the NAME: keys differ too and only the
			// case-insensitive comparison can call it a duplicate; the
			// field loop alone would find no common key and re-sign.
			name: "e case-only difference", st: usStation(),
			seed: map[string]string{testKey1: strings.ToLower(testDetails)},
			want: Duplicate, old: strings.ToLower(testDetails), new: testDetails,
			wantStore: map[string]string{testKey1: strings.ToLower(testDetails)},
			wantCalls: []string{get(legacy), get(testKey1)},
		},
		{
			// The station lost US_PARK. Only old fields are looked up in
			// the new list (1917-1930), and a missing one is not a
			// change, so the QSO is signed again.
			// go-gabbi replaces the row; TrustedQSL keeps the old one
			// (dupe-lost fixture).
			name: "f station loses a field, go-gabbi replaces the row", st: usStation(),
			seed:      map[string]string{testKey1: testDetailsPark},
			want:      Signed,
			wantStore: map[string]string{testKey1: testDetails},
			wantCalls: []string{get(legacy), get(testKey1), del(testKey1), put(testKey1, testDetails)},
		},
		{
			// Legacy key found: duplicate with no details reported
			// (1842-1868). go-gabbi deletes the legacy key and replaces
			// the current one; TrustedQSL keeps the legacy row and adds
			// the current key only if it is absent (dupe-legacy fixture).
			name: "g legacy key, go-gabbi removes it", st: usStation(),
			seed:      map[string]string{legacy: "whatever"},
			want:      Duplicate,
			wantStore: map[string]string{testKey1: testDetails},
			wantCalls: []string{get(legacy), del(legacy), put(testKey1, testDetails)},
		},
		{
			// An old entry that is only "NAME:" never counts as changed
			// (key != oldstn[i], 1925), so the QSO is signed again.
			// go-gabbi replaces the row; TrustedQSL keeps it.
			name: "old field empty, go-gabbi replaces the row", st: usStation(),
			seed:      map[string]string{testKey1: "CQZ: , GRIDSQUARE: EM10DH, ITUZ: 7, US_COUNTY: Travis, US_STATE: TX"},
			want:      Signed,
			wantStore: map[string]string{testKey1: testDetails},
			wantCalls: []string{get(legacy), get(testKey1), del(testKey1), put(testKey1, testDetails)},
		},
		{
			// Spaces are stripped before comparing (1897-1909), so a
			// spacing-only difference is not a change and the QSO is
			// signed again. go-gabbi replaces the row; TrustedQSL keeps it.
			name: "spacing only, go-gabbi replaces the row", st: usStation(),
			seed:      map[string]string{testKey1: "CQZ:4,GRIDSQUARE:EM10DH,ITUZ:7,US_COUNTY:Travis,US_STATE:TX"},
			want:      Signed,
			wantStore: map[string]string{testKey1: testDetails},
			wantCalls: []string{get(legacy), get(testKey1), del(testKey1), put(testKey1, testDetails)},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := newMapStore()
			for k, v := range tt.seed {
				store.m[k] = v
			}
			out, rep, _ := runSign(t, []Credential{cred}, tt.st, []QSO{writerQSO("W1AW", 1)}, SignOptions{Dupes: store})
			wantOutcomes(t, rep, tt.want)
			r := rep.Results[0]
			if r.OldDetails != tt.old || r.NewDetails != tt.new {
				t.Errorf("details = %q / %q, want %q / %q", r.OldDetails, r.NewDetails, tt.old, tt.new)
			}
			if !mapsEqual(store.m, tt.wantStore) {
				t.Errorf("store = %v, want %v", store.m, tt.wantStore)
			}
			if !slices.Equal(store.calls, tt.wantCalls) {
				t.Errorf("calls = %q\nwant    %q", store.calls, tt.wantCalls)
			}
			rs := parseGAbbI(t, out)
			wantContacts := 0
			if tt.want == Signed {
				wantContacts = 1
			} else {
				var qe *QSOError
				if !errors.As(r.Err, &qe) || !errors.Is(qe, ErrDuplicate) || qe.Index != 0 {
					t.Errorf("Result.Err = %v, want a QSOError at index 0 wrapping ErrDuplicate", r.Err)
				}
			}
			if n := countType(rs, "tCONTACT"); n != wantContacts {
				t.Errorf("%d tCONTACT records, want %d", n, wantContacts)
			}
		})
	}

	t.Run("b the same QSO twice", func(t *testing.T) {
		store := newMapStore()
		out, rep, err := runSign(t, []Credential{cred}, usStation(),
			[]QSO{writerQSO("W1AW", 1), writerQSO("w1aw ", 1)}, SignOptions{Dupes: store})
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		wantOutcomes(t, rep, Signed, Duplicate)
		if r := rep.Results[1]; r.OldDetails != testDetails || r.NewDetails != testDetails {
			t.Errorf("details = %q / %q", r.OldDetails, r.NewDetails)
		}
		if n := countType(parseGAbbI(t, out), "tCONTACT"); n != 1 {
			t.Errorf("%d tCONTACT records, want 1", n)
		}
	})
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func TestSignDupeKeepsPreamble(t *testing.T) {
	// tqsl writes tCERT and tSTATION as they are returned
	// (apps/tqsl.cpp:2363-2373), before signing and the dupe check
	// (tqslconvert.cpp:1820-1849), so a duplicate on a cert not yet seen
	// leaves them in the file.
	cred := newTestCredential(t)
	store := newMapStore()
	store.m[testKey1] = testDetails
	out, rep, err := runSign(t, []Credential{cred}, usStation(),
		[]QSO{writerQSO("W1AW", 1), writerQSO("W1AW", 2)}, SignOptions{Dupes: store})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	wantOutcomes(t, rep, Duplicate, Signed)
	rs := parseGAbbI(t, out)
	wantTypes(t, rs, "TQSL_IDENT", "tCERT", "tSTATION", "tCONTACT")
	if d, _ := rs[3].get("QSO_DATE"); d != "2026-11-02" {
		t.Errorf("tCONTACT QSO_DATE = %q, want the second QSO", d)
	}

	// Nothing else: the preamble alone, and ErrNoQSOs.
	store = newMapStore()
	store.m[testKey1] = testDetails
	out, _, err = runSign(t, []Credential{cred}, usStation(), []QSO{writerQSO("W1AW", 1)}, SignOptions{Dupes: store})
	if !errors.Is(err, ErrNoQSOs) {
		t.Fatalf("err = %v, want ErrNoQSOs", err)
	}
	wantTypes(t, parseGAbbI(t, out), "TQSL_IDENT", "tCERT", "tSTATION")
}

func TestSignSignFailureKeepsPreamble(t *testing.T) {
	// Signing happens after tCERT and tSTATION were returned
	// (tqslconvert.cpp:1576, 1813-1820), so they stay in the file.
	cred := newTestCredential(t)
	bad := Credential{Cert: cred.Cert, Signer: fakeSigner{
		pub:  cred.Signer.Public(),
		sign: func([]byte) ([]byte, error) { return nil, errTestSigner },
	}}
	out, rep, err := runSign(t, []Credential{bad}, usStation(), []QSO{writerQSO("W1AW", 1)}, SignOptions{})
	if !errors.Is(err, ErrNoQSOs) {
		t.Fatalf("err = %v, want ErrNoQSOs", err)
	}
	wantOutcomes(t, rep, Failed)
	if !errors.Is(rep.Results[0].Err, errTestSigner) {
		t.Errorf("Result.Err = %v, want the signer error", rep.Results[0].Err)
	}
	wantTypes(t, parseGAbbI(t, out), "TQSL_IDENT", "tCERT", "tSTATION")
}

func badQSO() QSO {
	q := writerQSO("W1AW", 3)
	q.Band = "99M" // Invalid BAND, tqslconvert.cpp:1438-1451
	return q
}

func TestSignCompliant(t *testing.T) {
	// Errors and duplicates are reported and skipped
	// (apps/tqsl.cpp:2491-2494); tqsl exits 9 (2644-2645), which is nil
	// with nonzero counts.
	cred := newTestCredential(t)
	out, rep, err := runSign(t, []Credential{cred}, usStation(),
		[]QSO{writerQSO("W1AW", 1), writerQSO("W1AW", 1), badQSO()},
		SignOptions{Action: Compliant, Dupes: newMapStore()})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	wantOutcomes(t, rep, Signed, Duplicate, Failed)
	if rep.Signed != 1 || rep.Duplicates != 1 || rep.Failed != 1 || rep.OutOfRange != 0 || !rep.Commit {
		t.Errorf("report = %+v", rep)
	}
	var qe *QSOError
	if !errors.As(rep.Results[2].Err, &qe) || qe.Index != 2 || qe.Field != "BAND" || !errors.Is(qe, ErrInvalidQSO) {
		t.Errorf("Results[2].Err = %v, want an ErrInvalidQSO QSOError on BAND at index 2", rep.Results[2].Err)
	}
	wantTypes(t, parseGAbbI(t, out), "TQSL_IDENT", "tCERT", "tSTATION", "tCONTACT")
}

func TestSignCompliantNothingSigned(t *testing.T) {
	// Everything a duplicate: tqsl exits 8 (apps/tqsl.cpp:2642-2643). With
	// no record written it never commits (2730-2779) and
	// tqsl_endConverter rolls back (tqslconvert.cpp:542-545), so even
	// go-gabbi's legacy-key migration below is undone.
	cred := newTestCredential(t)
	store := newMapStore()
	store.m[testLegacyKey(cred)] = "x"
	_, rep, err := runSign(t, []Credential{cred}, usStation(), []QSO{writerQSO("W1AW", 1)},
		SignOptions{Action: Compliant, Dupes: store})
	if !errors.Is(err, ErrNoQSOs) {
		t.Fatalf("err = %v, want ErrNoQSOs", err)
	}
	if rep.Duplicates != 1 || rep.Commit {
		t.Errorf("report = %+v, want 1 duplicate and no Commit", rep)
	}
	// go-gabbi migrated the legacy entry inside the transaction, for the
	// caller to roll back. TrustedQSL would have kept the legacy row and
	// added the current key (tqslconvert.cpp:484, 513, 1853-1856).
	if !mapsEqual(store.m, map[string]string{testKey1: testDetails}) {
		t.Errorf("store = %v", store.m)
	}
}

// TestSignCallerRollbackRestoresLegacyKey: go-gabbi removes the legacy key
// inside the transaction (TrustedQSL never does, tqslconvert.cpp:513,
// 1853), so a caller that rolls back when Commit is false keeps it.
func TestSignCallerRollbackRestoresLegacyKey(t *testing.T) {
	cred := newTestCredential(t)
	legacy := testLegacyKey(cred)
	committed := map[string]string{legacy: "old station"}
	transaction := newMapStore()
	transaction.m = maps.Clone(committed)
	_, report, err := runSign(t, []Credential{cred}, usStation(), []QSO{writerQSO("W1AW", 1)},
		SignOptions{Action: Compliant, Dupes: transaction})
	if !errors.Is(err, ErrNoQSOs) || report.Commit {
		t.Fatalf("Sign = %v, Commit = %t", err, report.Commit)
	}
	if _, exists := transaction.m[legacy]; exists {
		t.Fatal("legacy key was not migrated in transaction")
	}
	if report.Commit {
		committed = maps.Clone(transaction.m)
	}
	if !maps.Equal(committed, map[string]string{legacy: "old station"}) {
		t.Fatalf("rollback did not retain original store: %v", committed)
	}
}

func TestSignAbort(t *testing.T) {
	// The first error or duplicate stops the run (apps/tqsl.cpp:2487-2490)
	// and the store is rolled back (2566-2571, 2598-2614).
	cred := newTestCredential(t)

	t.Run("duplicate", func(t *testing.T) {
		store := newMapStore()
		store.m[testKey1] = testDetails
		_, rep, err := runSign(t, []Credential{cred}, usStation(),
			[]QSO{writerQSO("W1AW", 1), writerQSO("W1AW", 2)}, SignOptions{Action: Abort, Dupes: store})
		var qe *QSOError
		if !errors.As(err, &qe) || !errors.Is(err, ErrDuplicate) || qe.Index != 0 {
			t.Fatalf("err = %v, want a QSOError at index 0 wrapping ErrDuplicate", err)
		}
		if rep.Commit || len(rep.Results) != 1 || rep.Duplicates != 1 {
			t.Errorf("report = %+v", rep)
		}
		for _, c := range store.calls {
			if strings.Contains(c, "2026-11-02") {
				t.Errorf("QSO 1 reached the store: %s", c)
			}
		}
	})

	t.Run("bad QSO", func(t *testing.T) {
		_, rep, err := runSign(t, []Credential{cred}, usStation(),
			[]QSO{writerQSO("W1AW", 1), badQSO(), writerQSO("W1AW", 2)}, SignOptions{Action: Abort, Dupes: newMapStore()})
		var qe *QSOError
		if !errors.As(err, &qe) || !errors.Is(err, ErrInvalidQSO) || qe.Index != 1 {
			t.Fatalf("err = %v, want a QSOError at index 1 wrapping ErrInvalidQSO", err)
		}
		if rep.Commit || len(rep.Results) != 2 || rep.Signed != 1 || rep.Failed != 1 {
			t.Errorf("report = %+v", rep)
		}
	})

	t.Run("no certificate", func(t *testing.T) {
		st := usStation()
		st.Call = "W1XYZ"
		_, _, err := runSign(t, []Credential{cred}, st, []QSO{writerQSO("W1AW", 1)}, SignOptions{Action: Abort})
		var qe *QSOError
		if !errors.As(err, &qe) || !errors.Is(err, ErrCertMismatch) || qe.Index != 0 {
			t.Fatalf("err = %v, want a QSOError at index 0 wrapping ErrCertMismatch", err)
		}
	})
}

func identText(t *testing.T, out []byte) string {
	t.Helper()
	rs := parseGAbbI(t, out)
	if len(rs) == 0 || rs[0].Type != "TQSL_IDENT" {
		t.Fatalf("output does not start with TQSL_IDENT: %v", recordTypes(rs))
	}
	v, _ := rs[0].get("TQSL_IDENT")
	return v
}

func TestSignAllNoDupes(t *testing.T) {
	// No duplicates: the first pass stands, with AllowDupes false
	// (apps/tqsl.cpp:2095, 2616-2619 not taken, 2646).
	cred := newTestCredential(t)
	out, rep, err := runSign(t, []Credential{cred}, usStation(),
		[]QSO{writerQSO("W1AW", 1), writerQSO("W1AW", 2)}, SignOptions{Action: All, Dupes: newMapStore(), Ident: testIdent()})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !rep.Commit || rep.Signed != 2 {
		t.Errorf("report = %+v", rep)
	}
	if id := identText(t, out); !strings.HasSuffix(id, "AllowDupes: false") {
		t.Errorf("ident = %q", id)
	}
}

func TestSignAllContinuesPastErrors(t *testing.T) {
	// Under All errors are ignored (apps/tqsl.cpp:2491-2494).
	cred := newTestCredential(t)
	out, rep, err := runSign(t, []Credential{cred}, usStation(),
		[]QSO{badQSO(), writerQSO("W1AW", 1)}, SignOptions{Action: All, Dupes: newMapStore()})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	wantOutcomes(t, rep, Failed, Signed)
	if !rep.Commit {
		t.Error("Commit = false")
	}
	if n := countType(parseGAbbI(t, out), "tCONTACT"); n != 1 {
		t.Errorf("%d tCONTACT records, want 1", n)
	}
}

func TestSignAllWithDupes(t *testing.T) {
	// Duplicates under All: roll back and sign again with allow_dupes
	// (apps/tqsl.cpp:2616-2619, 2712-2727, 2104-2107).
	cred := newTestCredential(t)
	qsos := []QSO{writerQSO("W1AW", 1), writerQSO("W1AW", 2)}
	store := newMapStore()
	store.m[testKey1] = testDetails
	_, rep, err := runSign(t, []Credential{cred}, usStation(), qsos, SignOptions{Action: All, Dupes: store})
	if !errors.Is(err, ErrRestart) {
		t.Fatalf("err = %v, want ErrRestart", err)
	}
	if rep.Commit || rep.Duplicates != 1 || rep.Signed != 1 {
		t.Errorf("report = %+v", rep)
	}

	spy := newMapStore()
	out, rep, err := runSign(t, []Credential{cred}, usStation(), qsos,
		SignOptions{Action: All, Dupes: spy, Restart: true, Ident: testIdent()})
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	if len(spy.calls) != 0 {
		t.Errorf("restart made store calls: %v", spy.calls) // tqslconvert.cpp:1824
	}
	if !rep.Commit || rep.Signed != 2 {
		t.Errorf("restart report = %+v", rep)
	}
	if id := identText(t, out); !strings.HasSuffix(id, "AllowDupes: true") {
		t.Errorf("ident = %q", id)
	}
	if n := countType(parseGAbbI(t, out), "tCONTACT"); n != 2 {
		t.Errorf("%d tCONTACT records, want 2", n)
	}

	t.Run("restart suppresses errors", func(t *testing.T) {
		_, rep, err := runSign(t, []Credential{cred}, usStation(), []QSO{badQSO(), writerQSO("W1AW", 1)},
			SignOptions{Action: Abort, Restart: true})
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		wantOutcomes(t, rep, Failed, Signed)
	})
}

func TestSignAllRestartAfterFullPass(t *testing.T) {
	// The restart decision comes after the whole log was read
	// (apps/tqsl.cpp:2338-2526, then 2616), so QSO 1 still reaches the
	// store after the duplicate at index 0.
	cred := newTestCredential(t)
	store := newMapStore()
	store.m[testKey1] = testDetails
	const key2 = "KF0TST20MW1AW14.250SSB2026-11-0215:30:00Z"
	_, rep, err := runSign(t, []Credential{cred}, usStation(),
		[]QSO{writerQSO("W1AW", 1), writerQSO("W1AW", 2)}, SignOptions{Action: All, Dupes: store})
	if !errors.Is(err, ErrRestart) {
		t.Fatalf("err = %v, want ErrRestart", err)
	}
	wantOutcomes(t, rep, Duplicate, Signed)
	if !slices.Contains(store.calls, "put "+key2+"="+testDetails) {
		t.Errorf("calls = %q, want the second QSO's put", store.calls)
	}
}

func TestSignEmpty(t *testing.T) {
	// numrecs == 0 gives exit 8 (apps/tqsl.cpp:2642-2643); processed == 0
	// rolls back (2634-2638).
	cred := newTestCredential(t)
	for _, seq := range []func(func(QSO) bool){slices.Values([]QSO(nil)), nil} {
		var buf bytes.Buffer
		store := newMapStore()
		rep, err := Sign(context.Background(), &buf, loadTestConfig(t, "config-11.35.xml"), []Credential{cred},
			usStation(), seq, SignOptions{Dupes: store})
		if !errors.Is(err, ErrNoQSOs) {
			t.Fatalf("err = %v, want ErrNoQSOs", err)
		}
		if buf.Len() != 0 || rep.Commit || len(store.calls) != 0 {
			t.Errorf("wrote %d bytes, report %+v, calls %v", buf.Len(), rep, store.calls)
		}
	}
}

var errTestStore = errors.New("test store failure")

func TestSignStoreError(t *testing.T) {
	// A store error stops the run and rolls back under every Action. This
	// deliberately differs from tqsl, which under compliant and all skips
	// the QSO and goes on (apps/tqsl.cpp:2491-2524). The delete case is
	// go-gabbi's own: TrustedQSL's delete always fails and is ignored
	// (tqslconvert.cpp:513, 1853, 1941), while go-gabbi's Delete on the
	// update path is real (see DupeStore) and its error stops the run.
	cred := newTestCredential(t)
	for _, tt := range []struct {
		name string
		set  func(*mapStore)
		st   Station
	}{
		{"get", func(s *mapStore) { s.getErr = errTestStore }, usStation()},
		{"put", func(s *mapStore) { s.putErr = errTestStore }, usStation()},
		{"delete on go-gabbi's update path", func(s *mapStore) { s.m[testKey1] = testDetails; s.delErr = errTestStore }, parkStation()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			store := newMapStore()
			tt.set(store)
			_, rep, err := runSign(t, []Credential{cred}, tt.st, []QSO{writerQSO("W1AW", 1)},
				SignOptions{Action: Compliant, Dupes: store})
			if !errors.Is(err, errTestStore) {
				t.Fatalf("err = %v, want the store error", err)
			}
			if rep.Commit {
				t.Error("Commit = true after a store error")
			}
		})
	}
}

func TestSignWriteError(t *testing.T) {
	// A write error aborts and rolls back (apps/tqsl.cpp:2365-2372,
	// 2546-2560).
	fw := &failWriter{n: 1}
	rep, err := Sign(context.Background(), fw, loadTestConfig(t, "config-11.35.xml"), []Credential{newTestCredential(t)},
		usStation(), slices.Values([]QSO{writerQSO("W1AW", 1)}), SignOptions{})
	if !errors.Is(err, errTestWrite) {
		t.Fatalf("err = %v, want the write error", err)
	}
	if rep.Commit {
		t.Error("Commit = true after a write error")
	}
}

func TestSignContextCancel(t *testing.T) {
	cred := newTestCredential(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	store := newMapStore()
	seq := func(yield func(QSO) bool) {
		if !yield(writerQSO("W1AW", 1)) {
			return
		}
		cancel()
		yield(writerQSO("W1AW", 2))
	}
	var buf bytes.Buffer
	rep, err := Sign(ctx, &buf, loadTestConfig(t, "config-11.35.xml"), []Credential{cred}, usStation(), seq,
		SignOptions{Dupes: store})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if rep.Commit || len(rep.Results) != 1 {
		t.Errorf("report = %+v", rep)
	}
	for _, c := range store.calls {
		if strings.Contains(c, "2026-11-02") {
			t.Errorf("cancelled QSO reached the store: %s", c)
		}
	}
}

func TestSignNilArguments(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	qs := slices.Values([]QSO{writerQSO("W1AW", 1)})
	if _, err := Sign(context.Background(), &bytes.Buffer{}, nil, nil, usStation(), qs, SignOptions{}); !errors.Is(err, ErrConfig) {
		t.Errorf("nil cfg: err = %v, want ErrConfig", err)
	}
	if _, err := Sign(context.Background(), nil, cfg, nil, usStation(), qs, SignOptions{}); !errors.Is(err, ErrConfig) {
		t.Errorf("nil writer: err = %v, want ErrConfig", err)
	}
}

// TestSignBadCredential: Sign checks every credential before the first QSO
// (see Sign), so a bad one stops the run with nothing written and Commit
// false, whatever its position.
func TestSignBadCredential(t *testing.T) {
	good := newTestCredential(t)
	rsa2048 := newTestKeyBits(t, 2048)
	other := newTestKeyBits(t, 1024)
	for _, tt := range []struct {
		name  string
		creds []Credential
		want  error
	}{
		{"nil signer", []Credential{{Cert: good.Cert}}, ErrNoKey},
		{"rsa 2048", []Credential{{Cert: good.Cert, Signer: rsa2048}}, ErrUnsupportedKey},
		{"mismatched key", []Credential{{Cert: good.Cert, Signer: other}}, ErrCertMismatch},
		{"nil cert", []Credential{{Signer: good.Signer}}, ErrNoCertificate},
		{"empty credential", []Credential{{}}, ErrNoCertificate},
		{"empty creds", nil, ErrNoCertificate},
		{"bad before good", []Credential{{Cert: good.Cert}, good}, ErrNoKey},
		{"good before bad", []Credential{good, {Signer: good.Signer}}, ErrNoCertificate},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, a := range []Action{Compliant, Abort, All} {
				store := newMapStore()
				out, rep, err := runSign(t, tt.creds, usStation(), []QSO{writerQSO("W1AW", 1)},
					SignOptions{Action: a, Dupes: store})
				if !errors.Is(err, tt.want) {
					t.Errorf("action %d: err = %v, want %v", a, err, tt.want)
				}
				if len(out) != 0 || rep.Commit || len(rep.Results) != 0 || len(store.calls) != 0 {
					t.Errorf("action %d: wrote %d bytes, report %+v, store calls %v", a, len(out), rep, store.calls)
				}
			}
		})
	}
}

func TestOnelineName(t *testing.T) {
	// X509_NAME_oneline: "/SN=value" per entry, bytes outside ' '..'~'
	// as \xHH.
	ca, _ := newARRLNamedCA(t)
	const want = "/C=US/ST=CT/L=Newington/O=American Radio Relay League/OU=Logbook of the World/" +
		"CN=Logbook of the World Production CA/DC=arrl.org/emailAddress=lotw@arrl.org"
	if got := onelineName(ca.RawSubject); got != want {
		t.Errorf("onelineName = %q\nwant          %q", got, want)
	}
	raw, _ := asn1.Marshal(pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{1, 2, 3}, Value: "a\u00e9"}}})
	if got := onelineName(raw); got != `/1.2.3=a\xC3\xA9` {
		t.Errorf("onelineName = %q", got)
	}
	if got := onelineName([]byte{0xff}); got != "" {
		t.Errorf("onelineName(garbage) = %q, want empty", got)
	}
}

// onelineDifferences holds the rows of testdata/oneline/openssl.txt where
// onelineName differs from X509_NAME_oneline, by label, with what
// onelineName gives. The rows left are DER that onelineName does not read.
var onelineDifferences = map[string]string{
	// onelineName reads DER only. Go's x509 parser rejects these lengths
	// too, so no parsed certificate holds such a name.
	"non-minimal length":                       "",
	"indefinite-length constructed UTF8String": "",
	// encoding/asn1 rejects an OID arc above 2^31-1; so does Go's x509
	// parser.
	"OID arc of 2^31": "",
}

// TestOnelineNameMatchesOpenSSL compares onelineName with the output of
// testdata/oneline/oneline.c, which runs OpenSSL's X509_NAME_oneline with
// TrustedQSL's 256-byte buffer on each name. A name OpenSSL cannot decode
// ("d2i failed") must give "".
func TestOnelineNameMatchesOpenSSL(t *testing.T) {
	label, n := "", 0
	seen := map[string]bool{}
	got := map[string]string{}
	oracle := string(readTestdata(t, "oneline/openssl.txt"))
	if !strings.HasPrefix(oracle, opensslHeader) {
		t.Fatalf("openssl.txt does not start with %q: both oracles must come "+
			"from the OpenSSL version objects.txt names (see opensslHeader in "+
			"shortname_test.go)", opensslHeader)
	}
	for i, line := range strings.Split(oracle, "\n") {
		if strings.HasPrefix(line, "# ") {
			label = line[2:]
			continue
		}
		if line == "" {
			continue
		}
		hexDER, want, ok := strings.Cut(line, "\t")
		der, err := hex.DecodeString(hexDER)
		if !ok || err != nil || want == "NULL" {
			t.Fatalf("testdata/oneline/openssl.txt:%d: malformed line %q", i+1, line)
		}
		n++
		if want == "d2i failed" {
			want = ""
		}
		got[label] = onelineName(der)
		if d, ok := onelineDifferences[label]; ok {
			seen[label] = true
			if got[label] == want {
				t.Errorf("%s: onelineName now matches OpenSSL (%q); remove it from onelineDifferences", label, want)
			} else if got[label] != d {
				t.Errorf("%s: onelineName = %q, want the recorded difference %q (OpenSSL %q)", label, got[label], d, want)
			}
			continue
		}
		if got[label] != want {
			t.Errorf("%s: onelineName = %q, OpenSSL %q", label, got[label], want)
		}
	}
	if n < 80 {
		t.Fatalf("read %d names, want at least 80", n)
	}
	for l := range onelineDifferences {
		if !seen[l] {
			t.Errorf("difference %q has no row in openssl.txt", l)
		}
	}
	// The cases this test exists for, by name.
	for l, want := range map[string]string{
		"slash and plus in a value":    `/CN=A\/B\+C`,
		"two-entry RDN then a new RDN": "/CN=A+O=B/OU=C",
		"INTEGER 5":                    "",
		// Names OpenSSL gives from its whole object table.
		"businessCategory and unstructuredName":        "/businessCategory=bc/unstructuredName=un",
		"description, name and organizationIdentifier": "/description=d/name=n/organizationIdentifier=org",
		"EV jurisdiction types":                        "/jurisdictionL=l/jurisdictionST=s/jurisdictionC=US",
		"object that is not an attribute type":         "/rsaEncryption=x",
		"TrustedQSL object other than AROcallsign":     "/dxccEntity=291/tqslCRQCountry=US",
		"two-arc OID 1.3 as a type":                    "/ORG=x",
		"short name that holds a slash":                "/RSA-SHA512/224=x",
		"unknown OID beside a TrustedQSL arc":          "/1.3.6.1.4.1.12348.1.15=x",
	} {
		if got[l] != want {
			t.Errorf("%s: onelineName = %q, want %q", l, got[l], want)
		}
	}
}

// FuzzOnelineName checks that onelineName never panics and always gives
// printable ASCII that fits TrustedQSL's 256-byte buffer.
func FuzzOnelineName(f *testing.F) {
	for _, line := range strings.Split(string(readTestdata(f, "oneline/openssl.txt")), "\n") {
		if h, _, ok := strings.Cut(line, "\t"); ok && !strings.HasPrefix(line, "#") {
			if der, err := hex.DecodeString(h); err == nil {
				f.Add(der)
			}
		}
	}
	f.Fuzz(func(t *testing.T, der []byte) {
		s := onelineName(der)
		if len(s) > 255 {
			t.Fatalf("onelineName = %d bytes, want at most 255", len(s))
		}
		for i := 0; i < len(s); i++ {
			if s[i] < ' ' || s[i] > '~' {
				t.Fatalf("onelineName = %q holds byte %#x", s, s[i])
			}
		}
	})
}

func TestSignValueCheckBeforeCertLookup(t *testing.T) {
	// The band check (tqslconvert.cpp:1438) comes before
	// find_matching_cert (1537), so an invalid band on a QSO no cert
	// covers is reported as the band, not as a date mismatch.
	q := dayQSO(2019, 1, 1) // before the default cert's 2020-05-14
	q.Band = "99M"
	for _, a := range []Action{Compliant, Abort} {
		_, rep, err := runSign(t, []Credential{newTestCredential(t)}, usStation(), []QSO{q}, SignOptions{Action: a})
		wantOutcomes(t, rep, Failed)
		var qe *QSOError
		if !errors.As(rep.Results[0].Err, &qe) || !errors.Is(qe, ErrInvalidQSO) || errors.Is(qe, ErrDateRange) || qe.Field != "BAND" {
			t.Errorf("action %d: Result.Err = %v, want an ErrInvalidQSO QSOError on BAND", a, rep.Results[0].Err)
		}
		if a == Abort && !errors.Is(err, ErrInvalidQSO) {
			t.Errorf("Abort: err = %v, want ErrInvalidQSO", err)
		}
	}
}

func TestSignModeMappingMatchesTrustedQSLPreamble(t *testing.T) {
	// Debian TrustedQSL 2.8.7, with this chained mapping and two contacts at
	// the same station, emits DATA after tCERT/tSTATION and then SSB.
	cfg := withModeMap(t, loadTestConfig(t, "config-11.35.xml"), map[string]string{"CW": "SSB", "SSB": "DATA"})
	first, second := writerQSO("W1AW", 1), writerQSO("W1AW", 2)
	first.Mode, second.Mode = "CW", "CW"
	var out bytes.Buffer
	report, err := Sign(context.Background(), &out, cfg, []Credential{newTestCredential(t)}, usStation(), slices.Values([]QSO{first, second}), SignOptions{Action: Compliant})
	if err != nil || report.Signed != 2 {
		t.Fatalf("Sign = %v, report %+v", err, report)
	}
	records := parseGAbbI(t, out.Bytes())
	var modes []string
	for _, record := range records {
		if record.Type == "tCONTACT" {
			mode, ok := record.get("MODE")
			if !ok {
				t.Fatal("contact has no MODE")
			}
			modes = append(modes, mode)
		}
	}
	if !slices.Equal(modes, []string{"DATA", "SSB"}) {
		t.Fatalf("contact modes = %v, want [DATA SSB]", modes)
	}
}

func TestSignModeRemappingRetainsSubmode(t *testing.T) {
	cfg := withModeMap(t, loadTestConfig(t, "config-11.35.xml"), map[string]string{"CW%USB": "SSB", "SSB%USB": "DATA", "DATA%USB": "DATA"})
	q := writerQSO("W1AW", 1)
	q.Mode, q.Submode = "CW", "USB"
	var out bytes.Buffer
	report, err := Sign(context.Background(), &out, cfg, []Credential{newTestCredential(t)}, usStation(), slices.Values([]QSO{q}), SignOptions{Action: Compliant})
	if err != nil || report.Signed != 1 {
		t.Fatalf("Sign = %v, report %+v", err, report)
	}
	for _, record := range parseGAbbI(t, out.Bytes()) {
		if record.Type == "tCONTACT" {
			mode, _ := record.get("MODE")
			if mode != "DATA" {
				t.Fatalf("MODE = %q, want DATA", mode)
			}
			return
		}
	}
	t.Fatal("no contact")
}

// TestSignDeferredStationSameCert: after a QSO fails the mode mapping that
// follows a new tCERT, need_station_rec stays set (tqslconvert.cpp:1573), so
// the next QSO on that certificate gets a tSTATION even though the station
// is unchanged (1813-1816). testdata/tq8/*/deferred-station covers the
// same rule across a certificate switch.
func TestSignDeferredStationSameCert(t *testing.T) {
	cfg := withModeMap(t, loadTestConfig(t, "config-11.35.xml"), map[string]string{"CW": "SSB", "SSB": "BOGUS"})
	fa, fb := defaultTestCertFields(), defaultTestCertFields()
	fa.QSONotBefore, fa.QSONotAfter = "2020-01-01", "2025-12-31"
	fb.QSONotBefore, fb.QSONotAfter = "2026-01-01", "2035-12-31"
	a, b := newTestCredentialWith(t, fa), newTestCredentialWith(t, fb)
	q1, q2, q3 := dayQSO(2025, 11, 1), dayQSO(2026, 11, 1), dayQSO(2026, 11, 2)
	q1.Mode, q2.Mode, q3.Mode = "FM", "CW", "FM"
	var out bytes.Buffer
	rep, err := Sign(context.Background(), &out, cfg, []Credential{a, b}, usStation(), slices.Values([]QSO{q1, q2, q3}), SignOptions{})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	wantOutcomes(t, rep, Signed, Failed, Signed)
	rs := parseGAbbI(t, out.Bytes())
	wantTypes(t, rs, "TQSL_IDENT", "tCERT", "tSTATION", "tCONTACT", "tCERT", "tSTATION", "tCONTACT")
	if s, c := rs[5].uid(t, "STATION_UID"), rs[5].uid(t, "CERT_UID"); s != 2 || c != 2 {
		t.Errorf("deferred tSTATION: STATION_UID %d, CERT_UID %d, want 2 and 2", s, c)
	}
	if s := rs[6].uid(t, "STATION_UID"); s != 2 {
		t.Errorf("tCONTACT STATION_UID = %d, want 2", s)
	}
}

// TestSignRejectsInvalidFilterDate: a filter date that is set but not a
// real date is a caller error, reported before any QSO is read.
func TestSignRejectsInvalidFilterDate(t *testing.T) {
	cred := newTestCredential(t)
	for _, opt := range []SignOptions{
		{From: Date{2021, 13, 1}},
		{To: Date{2021, time.February, 30}},
		{From: Date{2021, time.January, 1}, To: Date{0, time.January, 1}},
	} {
		store := newMapStore()
		opt.Dupes = store
		out, rep, err := runSign(t, []Credential{cred}, usStation(), []QSO{writerQSO("W1AW", 1)}, opt)
		if !errors.Is(err, ErrInvalidDate) {
			t.Errorf("From %v, To %v: err = %v, want ErrInvalidDate", opt.From, opt.To, err)
		}
		if len(out) != 0 || rep.Commit || len(rep.Results) != 0 || len(store.calls) != 0 {
			t.Errorf("From %v, To %v: wrote %d bytes, report %+v, store calls %v", opt.From, opt.To, len(out), rep, store.calls)
		}
	}
}

// TestSignDuplicateIgnoresGridCase: a row written when go-gabbi kept the
// grid's case still counts as a duplicate when nothing else in the station
// changed. TrustedQSL compares the stored details with strcasecmp
// (tqslconvert.cpp:1892-1895). When the station also gained or lost a field,
// that comparison fails and the field loop compares values case-sensitively
// (tqslconvert.cpp:1917-1927), so the grid's case counts as a change: the QSO
// is reported as a duplicate with the old and new details.
func TestSignDuplicateIgnoresGridCase(t *testing.T) {
	cred := newTestCredential(t)
	old := strings.Replace(testDetails, "EM10DH", "em10dh", 1)
	store := newMapStore()
	store.m[testKey1] = old
	_, rep, _ := runSign(t, []Credential{cred}, usStation(), []QSO{writerQSO("W1AW", 1)}, SignOptions{Dupes: store})
	wantOutcomes(t, rep, Duplicate)
	if r := rep.Results[0]; r.OldDetails != old || r.NewDetails != testDetails {
		t.Errorf("details = %q / %q, want %q / %q", r.OldDetails, r.NewDetails, old, testDetails)
	}
	if want := map[string]string{testKey1: old}; !mapsEqual(store.m, want) {
		t.Errorf("store = %v, want %v", store.m, want)
	}
}

// badPageConfig is the real configuration with an undefined field on page 1.
func badPageConfig(t *testing.T) *Config {
	t.Helper()
	x := replaceOnce(t, readTestdata(t, "config-11.35.xml"), `<page Id="1" follows="0">`,
		`<page Id="1" follows="0"><pageField>NOPE</pageField>`)
	cfg, err := ParseConfig(bytes.NewReader(x))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	return cfg
}

// failStore fails the test when Sign calls it.
type failStore struct{ t *testing.T }

func (s failStore) Get(context.Context, string) (string, bool, error) {
	s.t.Error("DupeStore.Get called")
	return "", false, nil
}
func (s failStore) Put(context.Context, string, string) error {
	s.t.Error("DupeStore.Put called")
	return nil
}
func (s failStore) Delete(context.Context, string) error {
	s.t.Error("DupeStore.Delete called")
	return nil
}

// badRangeConfig is the real configuration with CQZ's range reversed, a
// fault update_page finds on page 1 (location.cpp:2065-2070).
func badRangeConfig(t *testing.T) *Config {
	t.Helper()
	x := replaceOnce(t, readTestdata(t, "config-11.35.xml"), `lower="1" type="I" upper="40" />`,
		`lower="40" type="I" upper="1" />`)
	cfg, err := ParseConfig(bytes.NewReader(x))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	return cfg
}

// emptyPageFieldConfig is the real configuration with a field whose Id is
// empty, which init_loc_maps accepts (location.cpp:1669-1670), and an empty
// pageField on page 1, which make_page fails whatever fields exist (2187).
func emptyPageFieldConfig(t *testing.T) *Config {
	t.Helper()
	x := replaceOnce(t, readTestdata(t, "config-11.35.xml"), `</locfields>`,
		`<field Id="" flags="0" intype="1" label="Empty" len="6" type="C" /></locfields>`)
	x = replaceOnce(t, x, `<page Id="1" follows="0">`, `<page Id="1" follows="0"><pageField></pageField>`)
	cfg, err := ParseConfig(bytes.NewReader(x))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	return cfg
}

// configFaults are the configuration faults that stop a run before any QSO is
// read, with the TrustedQSL text each carries.
func configFaults(t *testing.T) []struct {
	name string
	cfg  *Config
	text string
} {
	return []struct {
		name string
		cfg  *Config
		text string
	}{
		{"undefined page field", badPageConfig(t), "TQSL Configuration file invalid - page references undefined field."},
		{"empty pageField, field with empty Id", emptyPageFieldConfig(t), "TQSL Configuration file invalid - page references undefined field."},
		{"reversed range", badRangeConfig(t), "TQSL Configuration file invalid - field range order incorrect."},
	}
}

// TestSignBadConfig: tqsl_load_loc returns the update_page error
// (location.cpp:2975-2976) and tqsl_getStationLocation builds every page
// (2229-2234, 3233-3237), so a configuration fault found while validating the
// station stops Sign before it reads, writes or touches the store, under every
// Action. An invalid station is not a configuration fault and stays per QSO.
func TestSignBadConfig(t *testing.T) {
	cred := newTestCredential(t)
	for _, fault := range configFaults(t) {
		for _, tt := range []struct {
			name string
			opt  SignOptions
		}{
			{"compliant", SignOptions{Action: Compliant}},
			{"abort", SignOptions{Action: Abort}},
			{"all", SignOptions{Action: All}},
			{"restart", SignOptions{Action: All, Restart: true}},
		} {
			t.Run(fault.name+"/"+tt.name, func(t *testing.T) {
				tt.opt.Dupes = failStore{t}
				var out bytes.Buffer
				read := false
				qsos := func(yield func(QSO) bool) { read = true; yield(writerQSO("W1AW", 1)) }
				rep, err := Sign(context.Background(), &out, fault.cfg, []Credential{cred}, usStation(), qsos, tt.opt)
				if !errors.Is(err, ErrConfig) || errors.Is(err, ErrNoQSOs) || errors.Is(err, ErrInvalidStation) ||
					!strings.Contains(err.Error(), fault.text) {
					t.Errorf("err = %v, want ErrConfig with %q, not ErrNoQSOs", err, fault.text)
				}
				var qe *QSOError
				if errors.As(err, &qe) {
					t.Errorf("err is a QSOError: %v", err)
				}
				if out.Len() != 0 {
					t.Errorf("wrote %d bytes: %q", out.Len(), out.String())
				}
				if read {
					t.Error("Sign read the QSOs")
				}
				if !reflect.DeepEqual(rep, Report{}) {
					t.Errorf("report = %+v, want zero", rep)
				}
			})
		}
	}

	t.Run("invalid station stays per QSO", func(t *testing.T) {
		st := usStation()
		st.GridSquare = "ZZ99"
		var out bytes.Buffer
		rep, err := Sign(context.Background(), &out, loadTestConfig(t, "config-11.35.xml"), []Credential{cred}, st,
			slices.Values([]QSO{writerQSO("W1AW", 1)}), SignOptions{Action: Compliant})
		if !errors.Is(err, ErrNoQSOs) || errors.Is(err, ErrConfig) {
			t.Errorf("err = %v, want ErrNoQSOs", err)
		}
		if len(rep.Results) != 1 || rep.Results[0].Outcome != Failed || !errors.Is(rep.Results[0].Err, ErrInvalidStation) {
			t.Errorf("results = %+v, want one Failed result wrapping ErrInvalidStation", rep.Results)
		}
		if !strings.Contains(out.String(), "TQSL_IDENT") {
			t.Errorf("ident not written: %q", out.String())
		}
	})
}
