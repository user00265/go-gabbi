package gabbi

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"testing"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

func findExtension(c *x509.Certificate, oid []int) ([]byte, bool) {
	for _, e := range c.Extensions {
		if e.Id.Equal(oid) {
			return e.Value, true
		}
	}
	return nil, false
}

// TestTestCertRawExtensions proves the test helper writes ARRL's raw
// encoding: the extension's OCTET STRING holds the ASCII bytes directly, not
// a DER-wrapped string, as TrustedQSL reads it (tqsl_get_cert_ext,
// openssl_cert.cpp:5414-5466).
func TestTestCertRawExtensions(t *testing.T) {
	p := newTestPKI(t)
	f := defaultTestCertFields()
	for _, tt := range []struct {
		oid  []int
		want string
	}{
		{testOIDQSONotBefore, f.QSONotBefore},
		{testOIDQSONotAfter, f.QSONotAfter},
		{testOIDDXCC, f.DXCC},
		{testOIDSupersedes, f.Supersedes},
	} {
		v, ok := findExtension(p.Leaf, tt.oid)
		if !ok {
			t.Fatalf("extension %v missing", tt.oid)
		}
		if string(v) != tt.want {
			t.Errorf("extension %v = %q, want %q", tt.oid, v, tt.want)
		}
		// OCTET STRING tag, short length, then the ASCII bytes.
		if len(tt.want) < 128 {
			der := append([]byte{0x04, byte(len(tt.want))}, tt.want...)
			if !bytes.Contains(p.Leaf.Raw, der) {
				t.Errorf("extension %v: DER does not hold 04 %02x %q", tt.oid, len(tt.want), tt.want)
			}
		}
	}
}

func TestParseCertificate(t *testing.T) {
	p := newTestPKI(t)
	c, err := ParseCertificate(p.Leaf)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if c.X509 != p.Leaf {
		t.Error("X509 is not the input certificate")
	}
	if c.Callsign != "KF0TST" {
		t.Errorf("Callsign = %q, want KF0TST", c.Callsign)
	}
	if c.DXCC != 291 {
		t.Errorf("DXCC = %d, want 291", c.DXCC)
	}
	if want := (Date{2020, time.May, 14}); c.QSONotBefore != want {
		t.Errorf("QSONotBefore = %v, want %v", c.QSONotBefore, want)
	}
	if want := (Date{2029, time.March, 19}); c.QSONotAfter != want {
		t.Errorf("QSONotAfter = %v, want %v", c.QSONotAfter, want)
	}
	if c.Supersedes == nil {
		t.Fatal("Supersedes = nil")
	}
	if c.Supersedes.Raw != testSupersededIssuer+";724071" {
		t.Errorf("Supersedes.Raw = %q", c.Supersedes.Raw)
	}
	if c.Supersedes.Issuer != testSupersededIssuer {
		t.Errorf("Supersedes.Issuer = %q, want %q", c.Supersedes.Issuer, testSupersededIssuer)
	}
	if c.Supersedes.Serial == nil || c.Supersedes.Serial.Cmp(big.NewInt(724071)) != 0 {
		t.Errorf("Supersedes.Serial = %v, want 724071", c.Supersedes.Serial)
	}
}

func TestParseCertificateMissingNotAfter(t *testing.T) {
	p := newTestPKI(t)
	f := defaultTestCertFields()
	f.QSONotAfter = ""
	leaf := newTestCert(t, p.Inter, p.InterKey, p.Key.Public(), f)
	c, err := ParseCertificate(leaf)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if !c.QSONotAfter.IsZero() {
		t.Errorf("QSONotAfter = %v, want zero", c.QSONotAfter)
	}
	if c.QSONotBefore.IsZero() {
		t.Error("QSONotBefore is zero")
	}
}

func TestParseCertificateOptionalFields(t *testing.T) {
	p := newTestPKI(t)
	leaf := newTestCert(t, p.Inter, p.InterKey, p.Key.Public(), testCertFields{Callsign: "KF0TST"})
	c, err := ParseCertificate(leaf)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if !c.QSONotBefore.IsZero() || !c.QSONotAfter.IsZero() {
		t.Errorf("dates = %v, %v, want zero", c.QSONotBefore, c.QSONotAfter)
	}
	if c.DXCC != 0 {
		t.Errorf("DXCC = %d, want 0", c.DXCC)
	}
	if c.Supersedes != nil {
		t.Errorf("Supersedes = %+v, want nil", c.Supersedes)
	}
}

func TestParseCertificateNoCallsign(t *testing.T) {
	p := newTestPKI(t)
	f := defaultTestCertFields()
	f.Callsign = ""
	leaf := newTestCert(t, p.Inter, p.InterKey, p.Key.Public(), f)
	_, err := ParseCertificate(leaf)
	if !errors.Is(err, ErrNoCertificate) {
		t.Fatalf("err = %v, want ErrNoCertificate", err)
	}
	if !strings.Contains(err.Error(), "no AROcallsign") {
		t.Errorf("err = %q, want it to mention %q", err, "no AROcallsign")
	}
}

func TestParseCertificateDXCC(t *testing.T) {
	// TQSL reads the value with strtol(buf, NULL, 10)
	// (openssl_cert.cpp:2083-2088).
	tests := []struct {
		raw     string
		want    int
		wantErr bool
	}{
		{raw: "291", want: 291},
		{raw: "0", want: 0},
		{raw: " 291", want: 291},
		{raw: "+291", want: 291},
		{raw: "291x", want: 291},
		{raw: "x291", wantErr: true},
		{raw: "-1", wantErr: true},
		{raw: " ", wantErr: true},
		{raw: "99999999999999999999", wantErr: true},
	}
	p := newTestPKI(t)
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			f := defaultTestCertFields()
			f.DXCC = tt.raw
			c, err := ParseCertificate(newTestCert(t, p.Inter, p.InterKey, p.Key.Public(), f))
			if tt.wantErr {
				if !errors.Is(err, ErrNoCertificate) {
					t.Fatalf("err = %v, want ErrNoCertificate", err)
				}
				if !strings.Contains(err.Error(), "1.3.6.1.4.1.12348.1.4") {
					t.Errorf("err = %q, want it to name the OID", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseCertificate: %v", err)
			}
			if c.DXCC != tt.want {
				t.Errorf("DXCC = %d, want %d", c.DXCC, tt.want)
			}
		})
	}
}

// TestParseCertificateAcceptsInitDateDates checks that the QSO date
// extensions are read with tqsl_initDate alone, as
// tqsl_getCertificateQSONotBeforeDate and ...NotAfterDate read them
// (openssl_cert.cpp:1966-2014). tqsl_initDate accepts day 1 to 31 in any
// month (tqsllib.cpp:992), so 2020-02-30 loads.
func TestParseCertificateAcceptsInitDateDates(t *testing.T) {
	p := newTestPKI(t)
	f := defaultTestCertFields()
	f.QSONotBefore = "2020-02-30"
	f.QSONotAfter = "2029-4-31"
	c, err := ParseCertificate(newTestCert(t, p.Inter, p.InterKey, p.Key.Public(), f))
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if want := (Date{2020, time.February, 30}); c.QSONotBefore != want {
		t.Errorf("QSONotBefore = %v, want %v", c.QSONotBefore, want)
	}
	if want := (Date{2029, time.April, 31}); c.QSONotAfter != want {
		t.Errorf("QSONotAfter = %v, want %v", c.QSONotAfter, want)
	}
	if _, err := ParseDate("2020-02-30"); !errors.Is(err, ErrInvalidDate) {
		t.Errorf("ParseDate(2020-02-30): %v, want ErrInvalidDate", err)
	}
}

// TestParseCertificateDateLength checks the longest QSO date value
// TrustedQSL reads. tqsl_getCertificateQSONotBeforeDate and ...NotAfterDate
// pass a 40-byte buffer with a length of 39 (openssl_cert.cpp:1968-1969,
// 1993-1994), and tqsl_get_cert_ext fails on a value longer than that less
// one (5446), so TrustedQSL never signs with such a certificate
// (tqslconvert.cpp:588-593). go-gabbi refuses to load it.
func TestParseCertificateDateLength(t *testing.T) {
	p := newTestPKI(t)
	for _, tt := range []struct {
		name string
		mod  func(*testCertFields, string)
		get  func(*Certificate) Date
		oid  string
	}{
		{"not-before", func(f *testCertFields, v string) { f.QSONotBefore = v },
			func(c *Certificate) Date { return c.QSONotBefore }, "1.3.6.1.4.1.12348.1.2"},
		{"not-after", func(f *testCertFields, v string) { f.QSONotAfter = v },
			func(c *Certificate) Date { return c.QSONotAfter }, "1.3.6.1.4.1.12348.1.3"},
	} {
		for _, n := range []int{38, 39} {
			t.Run(fmt.Sprintf("%s %d bytes", tt.name, n), func(t *testing.T) {
				v := "2024-06-30" + strings.Repeat(" ", n-10)
				f := defaultTestCertFields()
				tt.mod(&f, v)
				c, err := ParseCertificate(newTestCert(t, p.Inter, p.InterKey, p.Key.Public(), f))
				if n <= 38 {
					if err != nil {
						t.Fatalf("ParseCertificate: %v", err)
					}
					if got := tt.get(c); got != (Date{2024, time.June, 30}) {
						t.Errorf("%s = %v, want 2024-06-30", tt.name, got)
					}
					return
				}
				if !errors.Is(err, ErrNoCertificate) || !errors.Is(err, ErrInvalidDate) || !strings.Contains(err.Error(), tt.oid) {
					t.Fatalf("err = %v, want ErrNoCertificate and ErrInvalidDate naming %s", err, tt.oid)
				}
			})
		}
	}
}

// TestParseCertificateDXCCLength checks the longest dxccEntity value
// TrustedQSL reads. tqsl_getCertificateDXCCEntity passes a 40-byte buffer
// with a length of 40 (openssl_cert.cpp:2067-2068), and tqsl_get_cert_ext
// fails on a value longer than that less one (5446). go-gabbi refuses to load
// such a certificate.
func TestParseCertificateDXCCLength(t *testing.T) {
	p := newTestPKI(t)
	for _, n := range []int{39, 40} {
		t.Run(fmt.Sprintf("%d bytes", n), func(t *testing.T) {
			f := defaultTestCertFields()
			f.DXCC = "291" + strings.Repeat(" ", n-3)
			c, err := ParseCertificate(newTestCert(t, p.Inter, p.InterKey, p.Key.Public(), f))
			if n <= 39 {
				if err != nil {
					t.Fatalf("ParseCertificate: %v", err)
				}
				if c.DXCC != 291 {
					t.Errorf("DXCC = %d, want 291", c.DXCC)
				}
				return
			}
			if !errors.Is(err, ErrNoCertificate) || !strings.Contains(err.Error(), "1.3.6.1.4.1.12348.1.4") {
				t.Fatalf("err = %v, want ErrNoCertificate naming 1.3.6.1.4.1.12348.1.4", err)
			}
		})
	}
}

// onelineOracleName returns the DER of the name labelled label in
// testdata/oneline/openssl.txt, and OpenSSL's output for it.
func onelineOracleName(t *testing.T, label string) ([]byte, string) {
	t.Helper()
	lines := strings.Split(string(readTestdata(t, "oneline/openssl.txt")), "\n")
	for i, l := range lines {
		if l == "# "+label && i+1 < len(lines) {
			h, out, _ := strings.Cut(lines[i+1], "\t")
			der, err := hex.DecodeString(h)
			if err != nil {
				t.Fatal(err)
			}
			return der, out
		}
	}
	t.Fatalf("no row %q in testdata/oneline/openssl.txt", label)
	return nil, ""
}

// certWithNames issues a user certificate with the callsign KF0TST, the
// default QSO dates and DXCC, and the given serial. Its issuer is the DER
// name issuer, and its subject is the DER name subject when that is not nil.
func certWithNames(t *testing.T, issuer, subject []byte, serial int64) *x509.Certificate {
	t.Helper()
	caKey := newTestKeyBits(t, 2048)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), RawSubject: issuer,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	f := defaultTestCertFields()
	key := newTestKey(t)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject: pkix.Name{CommonName: "Test Operator", ExtraNames: []pkix.AttributeTypeAndValue{{
			Type: testOIDCallsign, Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: []byte(f.Callsign)},
		}}},
		RawSubject: subject,
		NotBefore:  time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtraExtensions: []pkix.Extension{
			{Id: testOIDQSONotBefore, Value: []byte(f.QSONotBefore)},
			{Id: testOIDQSONotAfter, Value: []byte(f.QSONotAfter)},
			{Id: testOIDDXCC, Value: []byte(f.DXCC)},
		},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		// Go 1.26's x509 parser rejects ASN.1 tags such as INTEGER or
		// VisibleString directly, while Go 1.27 accepts them. Return a
		// minimal Certificate carrying the raw DER and names so tests can
		// still exercise checkNames and PEM/PKCS#12 encoding on both.
		rawSubj := subject
		if rawSubj == nil {
			rawSubj, err = asn1.Marshal(tmpl.Subject.ToRDNSequence())
			if err != nil {
				t.Fatal(err)
			}
		}
		return &x509.Certificate{
			Raw:          der,
			RawIssuer:    issuer,
			RawSubject:   rawSubj,
			SerialNumber: big.NewInt(serial),
			Extensions:   tmpl.ExtraExtensions,
		}
	}
	return c
}

// TestParseCertificateUndecodableName checks that a certificate whose
// issuer or subject OpenSSL cannot decode is refused. d2i_X509 fails on it,
// so TrustedQSL never loads it. The names come from
// testdata/oneline/openssl.txt, where OpenSSL reports "d2i failed" for them,
// and Go's x509 parser accepts both.
func TestParseCertificateUndecodableName(t *testing.T) {
	integer, out := onelineOracleName(t, "INTEGER 5")
	visible, out2 := onelineOracleName(t, "VisibleString")
	if out != "d2i failed" || out2 != "d2i failed" {
		t.Fatalf("oracle rows are %q and %q, want d2i failed", out, out2)
	}
	arrl, _ := onelineOracleName(t, "ARRL issuer")
	for _, tt := range []struct {
		name, which     string
		issuer, subject []byte
	}{
		{"INTEGER issuer attribute", "issuer", integer, nil},
		{"VisibleString subject attribute", "subject", arrl, visible},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseCertificate(certWithNames(t, tt.issuer, tt.subject, 5))
			if !errors.Is(err, ErrNoCertificate) || !strings.Contains(err.Error(), tt.which) {
				t.Fatalf("err = %v, want ErrNoCertificate naming the %s", err, tt.which)
			}
		})
	}
}

// TestParseCertificateNameSize checks the size limit of d2i_X509_NAME:
// OpenSSL decodes at most X509_NAME_MAX, 1 MiB, of a name's DER (x_name.c,
// x509_name_ex_d2i). Run on OpenSSL 3.6.5 in the TrustedQSL 2.8.8 image, a
// one-attribute name of 1048576 bytes decoded and one of 1048577 bytes did
// not. TrustedQSL cannot load a certificate with the larger issuer.
func TestParseCertificateNameSize(t *testing.T) {
	name := func(size int) []byte {
		for l := size - 30; l < size; l++ {
			der, err := asn1.Marshal(pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3},
				Value: asn1.RawValue{Tag: asn1.TagUTF8String, Bytes: bytes.Repeat([]byte("a"), l)}}}})
			if err != nil {
				t.Fatal(err)
			}
			if len(der) == size {
				return der
			}
		}
		t.Fatalf("no name of %d bytes", size)
		return nil
	}
	if _, err := ParseCertificate(certWithNames(t, name(1<<20), nil, 5)); err != nil {
		t.Errorf("issuer of 1048576 bytes: %v", err)
	}
	if _, err := ParseCertificate(certWithNames(t, name(1<<20+1), nil, 5)); !errors.Is(err, ErrNoCertificate) || !strings.Contains(err.Error(), "issuer") {
		t.Errorf("issuer of 1048577 bytes: err = %v, want ErrNoCertificate naming the issuer", err)
	}
}

func TestParseCertificateMalformed(t *testing.T) {
	p := newTestPKI(t)
	tests := []struct {
		name          string
		mod           func(*testCertFields)
		oid           string
		wantDateError bool
	}{
		{"bad not-before", func(f *testCertFields) { f.QSONotBefore = "2020-02-32" }, "1.3.6.1.4.1.12348.1.2", true},
		{"bad not-after", func(f *testCertFields) { f.QSONotAfter = "garbage" }, "1.3.6.1.4.1.12348.1.3", true},
		{"bad dxcc", func(f *testCertFields) { f.DXCC = "abc" }, "1.3.6.1.4.1.12348.1.4", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := defaultTestCertFields()
			tt.mod(&f)
			_, err := ParseCertificate(newTestCert(t, p.Inter, p.InterKey, p.Key.Public(), f))
			if !errors.Is(err, ErrNoCertificate) {
				t.Fatalf("err = %v, want ErrNoCertificate", err)
			}
			if !strings.Contains(err.Error(), tt.oid) {
				t.Errorf("err = %q, want it to name %s", err, tt.oid)
			}
			if tt.wantDateError && !errors.Is(err, ErrInvalidDate) {
				t.Errorf("err = %v, want it to wrap ErrInvalidDate too", err)
			}
		})
	}
}

// TestParseCertificateSupersededNeverFails checks that the
// supercededCertificate value never stops a certificate from loading.
// TrustedQSL copies it into a string and compares it, without parsing it
// (openssl_cert.cpp:1037-1053). It passes a buffer length of 255 (1037),
// tqsl_get_cert_ext fails on a value longer than that less one (5446), and
// TrustedQSL then skips the value, so Supersedes is nil.
func TestParseCertificateSupersededNeverFails(t *testing.T) {
	p := newTestPKI(t)
	issuer := testSupersededIssuer + ";"
	tests := []struct {
		name, raw string
		nilSup    bool
		issuer    string
		serial    int64
	}{
		{name: "trailing space", raw: issuer + "724071 "},
		{name: "trailing CRLF", raw: issuer + "724071\r\n"},
		{name: "no semicolon", raw: "garbage"},
		{name: "empty serial", raw: "/CN=x;"},
		{name: "signed serial", raw: "/CN=x;-5"},
		{name: "empty issuer", raw: ";5"},
		{name: "leading zero", raw: "/CN=x;0724071", issuer: "/CN=x", serial: 724071},
		{name: "254 bytes", raw: "/CN=" + strings.Repeat("x", 248) + ";1", issuer: "/CN=" + strings.Repeat("x", 248), serial: 1},
		{name: "255 bytes", raw: "/CN=" + strings.Repeat("x", 249) + ";1", nilSup: true},
		{name: "300 bytes", raw: "/CN=" + strings.Repeat("x", 294) + ";1", nilSup: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := defaultTestCertFields()
			f.Supersedes = tt.raw
			c, err := ParseCertificate(newTestCert(t, p.Inter, p.InterKey, p.Key.Public(), f))
			if err != nil {
				t.Fatalf("ParseCertificate: %v", err)
			}
			if tt.nilSup {
				if c.Supersedes != nil {
					t.Fatalf("Supersedes = %+v, want nil", c.Supersedes)
				}
				return
			}
			if c.Supersedes == nil {
				t.Fatal("Supersedes = nil")
			}
			if c.Supersedes.Raw != tt.raw {
				t.Errorf("Raw = %q, want %q", c.Supersedes.Raw, tt.raw)
			}
			if c.Supersedes.Issuer != tt.issuer {
				t.Errorf("Issuer = %q, want %q", c.Supersedes.Issuer, tt.issuer)
			}
			switch {
			case tt.serial == 0 && c.Supersedes.Serial != nil:
				t.Errorf("Serial = %v, want nil", c.Supersedes.Serial)
			case tt.serial != 0 && (c.Supersedes.Serial == nil || c.Supersedes.Serial.Int64() != tt.serial):
				t.Errorf("Serial = %v, want %d", c.Supersedes.Serial, tt.serial)
			}
		})
	}
}

func TestParseCertificateSupersedesLastSemicolon(t *testing.T) {
	p := newTestPKI(t)
	f := defaultTestCertFields()
	f.Supersedes = "/O=A;B/CN=C;42"
	c, err := ParseCertificate(newTestCert(t, p.Inter, p.InterKey, p.Key.Public(), f))
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if c.Supersedes.Issuer != "/O=A;B/CN=C" || c.Supersedes.Serial.Int64() != 42 {
		t.Errorf("Supersedes = %q;%v, want /O=A;B/CN=C;42", c.Supersedes.Issuer, c.Supersedes.Serial)
	}
}

func TestParseCertificateNil(t *testing.T) {
	if _, err := ParseCertificate(nil); !errors.Is(err, ErrNoCertificate) {
		t.Fatalf("err = %v, want ErrNoCertificate", err)
	}
}

func encodeP12(t testing.TB, enc *pkcs12.Encoder, key any, leaf *x509.Certificate, cas []*x509.Certificate, password string) []byte {
	t.Helper()
	b, err := enc.Encode(key, leaf, cas, password)
	if err != nil {
		t.Fatalf("pkcs12 Encode: %v", err)
	}
	return b
}

func TestLoadPKCS12Variants(t *testing.T) {
	p := newTestPKI(t)
	tests := []struct {
		name      string
		enc       *pkcs12.Encoder
		encPass   string
		loadPass  string
		first     *x509.Certificate
		cas       []*x509.Certificate
		wantChain []*x509.Certificate
	}{
		{"Modern2023 empty", pkcs12.Modern2023, "", "", p.Leaf, []*x509.Certificate{p.Inter, p.Root}, []*x509.Certificate{p.Inter, p.Root}},
		{"Modern2023 non-ASCII", pkcs12.Modern2023, "pässwörd", "pässwörd", p.Leaf, []*x509.Certificate{p.Inter, p.Root}, []*x509.Certificate{p.Inter, p.Root}},
		{"LegacyDES empty", pkcs12.LegacyDES, "", "", p.Leaf, []*x509.Certificate{p.Inter, p.Root}, []*x509.Certificate{p.Inter, p.Root}},
		{"LegacyDES password", pkcs12.LegacyDES, "pässwörd", "pässwörd", p.Leaf, []*x509.Certificate{p.Inter, p.Root}, []*x509.Certificate{p.Inter, p.Root}},
		{"LegacyRC2 password", pkcs12.LegacyRC2, "pässwörd", "pässwörd", p.Leaf, []*x509.Certificate{p.Inter, p.Root}, []*x509.Certificate{p.Inter, p.Root}},
		{"CA certs first", pkcs12.Modern2023, "", "", p.Root, []*x509.Certificate{p.Inter, p.Leaf}, []*x509.Certificate{p.Root, p.Inter}},
		{"leaf in the middle", pkcs12.Modern2023, "", "", p.Inter, []*x509.Certificate{p.Leaf, p.Root}, []*x509.Certificate{p.Inter, p.Root}},
		{"no chain", pkcs12.Modern2023, "", "", p.Leaf, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := encodeP12(t, tt.enc, p.Key, tt.first, tt.cas, tt.encPass)
			cred, chain, err := LoadPKCS12(data, tt.loadPass)
			if err != nil {
				t.Fatalf("LoadPKCS12: %v", err)
			}
			if cred.Cert == nil || cred.Cert.Callsign != "KF0TST" {
				t.Fatalf("Cert = %+v, want callsign KF0TST", cred.Cert)
			}
			if !cred.Cert.X509.Equal(p.Leaf) {
				t.Error("leaf is not the user certificate")
			}
			if !p.Key.PublicKey.Equal(cred.Signer.Public()) {
				t.Error("Signer does not hold the user key")
			}
			if len(chain) != len(tt.wantChain) {
				t.Fatalf("chain has %d certs, want %d", len(chain), len(tt.wantChain))
			}
			for i := range chain {
				if !chain[i].Equal(tt.wantChain[i]) {
					t.Errorf("chain[%d] = %q, want %q", i, chain[i].Subject.CommonName, tt.wantChain[i].Subject.CommonName)
				}
			}
		})
	}
}

// TestLoadPKCS12RejectsNoMAC checks that a file without a MAC is refused.
// TrustedQSL calls PKCS12_verify_mac first (openssl_cert.cpp:2874-2877),
// and OpenSSL fails it with PKCS12_R_MAC_ABSENT when the file has no MAC
// (crypto/pkcs12/p12_mutl.c, PKCS12_verify_mac), so TrustedQSL reports
// TQSL_PASSWORD_ERROR. go-gabbi reports ErrUnprotected instead, so the
// caller does not ask for a password that cannot help. go-pkcs12's
// Passwordless encoder writes no MAC.
func TestLoadPKCS12RejectsNoMAC(t *testing.T) {
	p := newTestPKI(t)
	data := encodeP12(t, pkcs12.Passwordless, p.Key, p.Leaf, []*x509.Certificate{p.Inter, p.Root}, "")
	for _, pw := range []string{"", "x"} {
		cred, chain, err := LoadPKCS12(data, pw)
		if !errors.Is(err, ErrUnprotected) {
			t.Fatalf("LoadPKCS12(%q): err = %v, want ErrUnprotected", pw, err)
		}
		if errors.Is(err, ErrPassword) {
			t.Errorf("LoadPKCS12(%q): err = %v also wraps ErrPassword", pw, err)
		}
		if strings.Contains(err.Error(), p12Probe) {
			t.Errorf("LoadPKCS12(%q): err = %q names the probe password", pw, err)
		}
		if cred.Cert != nil || cred.Signer != nil || chain != nil {
			t.Errorf("LoadPKCS12(%q) returned results with an error", pw)
		}
	}
}

// TestLoadPKCS12EmptyPasswordWithMAC checks that the probe for a missing MAC
// does not get in the way of a file that has a MAC and an empty password.
// TrustedQSL's default export uses AES-256 (openssl_cert.cpp:2436-2437),
// like Modern2023, and its weak-crypto option uses RC2-40, 3DES and a SHA-1
// MAC (2465-2469), like LegacyRC2.
func TestLoadPKCS12EmptyPasswordWithMAC(t *testing.T) {
	p := newTestPKI(t)
	for _, tt := range []struct {
		name string
		enc  *pkcs12.Encoder
	}{
		{"Modern2023", pkcs12.Modern2023},
		{"LegacyRC2", pkcs12.LegacyRC2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := encodeP12(t, tt.enc, p.Key, p.Leaf, []*x509.Certificate{p.Inter, p.Root}, "")
			cred, chain, err := LoadPKCS12(data, "")
			if err != nil {
				t.Fatalf("LoadPKCS12: %v", err)
			}
			if !cred.Cert.X509.Equal(p.Leaf) || len(chain) != 2 {
				t.Errorf("leaf %v, chain of %d", cred.Cert.Callsign, len(chain))
			}
			if _, _, err := LoadPKCS12(data, "x"); !errors.Is(err, ErrPassword) {
				t.Errorf("LoadPKCS12 with a wrong password: %v, want ErrPassword", err)
			}
		})
	}
}

// strayCert issues a certificate from p's intermediate with the given
// subject. When ca is false and bc is false it has no basicConstraints
// extension at all.
func strayCert(t *testing.T, p *testPKI, subject pkix.Name, bc, ca bool) *x509.Certificate {
	t.Helper()
	key := newTestKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          testSerial(t),
		Subject:               subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: bc,
		IsCA:                  ca,
	}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.Inter, key.Public(), p.InterKey)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestLoadPKCS12RejectsNonCAWithoutCallsign checks the rule TrustedQSL
// applies to each certificate bag (openssl_cert.cpp:2933-2959): a
// certificate is a CA when its basicConstraints extension says so, and any
// other certificate must have an AROcallsign subject entry, or the import
// fails with TQSL_CERT_TYPE_ERROR. tqsl_get_name_stuff skips an entry whose
// value, as a C string, does not fit a 256-byte buffer (4118-4127). Another
// user certificate with a callsign is accepted and returned in the chain.
func TestLoadPKCS12RejectsNonCAWithoutCallsign(t *testing.T) {
	p := newTestPKI(t)
	call := func(v string, tag int) pkix.Name {
		return pkix.Name{CommonName: "stray", ExtraNames: []pkix.AttributeTypeAndValue{{
			Type: testOIDCallsign, Value: asn1.RawValue{Tag: tag, Bytes: []byte(v)},
		}}}
	}
	plain := pkix.Name{CommonName: "stray"}
	tests := []struct {
		name  string
		stray *x509.Certificate
		first bool
		ok    bool
	}{
		{"non-CA without callsign", strayCert(t, p, plain, true, false), false, false},
		{"non-CA without callsign, first in the file", strayCert(t, p, plain, true, false), true, false},
		{"no basicConstraints, no callsign", strayCert(t, p, plain, false, false), false, false},
		{"callsign of 256 bytes", strayCert(t, p, call(strings.Repeat("K", 256), asn1.TagUTF8String), true, false), false, false},
		{"CA without callsign", strayCert(t, p, plain, true, true), false, true},
		{"other user certificate", strayCert(t, p, call("W1AW", asn1.TagUTF8String), true, false), false, true},
		{"callsign of 255 bytes", strayCert(t, p, call(strings.Repeat("K", 255), asn1.TagUTF8String), true, false), false, true},
		{"empty callsign", strayCert(t, p, call("", asn1.TagUTF8String), true, false), false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			first, cas := p.Leaf, []*x509.Certificate{tt.stray, p.Inter, p.Root}
			if tt.first {
				first, cas = tt.stray, []*x509.Certificate{p.Leaf, p.Inter, p.Root}
			}
			cred, chain, err := LoadPKCS12(encodeP12(t, pkcs12.Modern2023, p.Key, first, cas, ""), "")
			if !tt.ok {
				if !errors.Is(err, ErrNoCertificate) {
					t.Fatalf("err = %v, want ErrNoCertificate", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("LoadPKCS12: %v", err)
			}
			if !cred.Cert.X509.Equal(p.Leaf) || len(chain) != 3 || !chain[0].Equal(tt.stray) {
				t.Errorf("leaf %s, chain of %d", cred.Cert.Callsign, len(chain))
			}
		})
	}
}

// selfSignedCA returns a self-signed CA certificate whose subject, and so
// issuer, is the DER name name.
func selfSignedCA(t *testing.T, name []byte) *x509.Certificate {
	t.Helper()
	key := newTestKeyBits(t, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), RawSubject: name,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return &x509.Certificate{
			Raw:          der,
			RawIssuer:    name,
			RawSubject:   name,
			SerialNumber: big.NewInt(7),
		}
	}
	return c
}

// TestLoadPKCS12RejectsUndecodableCertificate checks that a file holding a
// certificate OpenSSL cannot decode is refused, a CA certificate included.
// TrustedQSL's import fails when M_PKCS12_certbag2x509 cannot decode a
// certificate bag (openssl_cert.cpp:2909-2912). The subject is the
// "VisibleString" row of testdata/oneline/openssl.txt, which OpenSSL cannot
// decode.
func TestLoadPKCS12RejectsUndecodableCertificate(t *testing.T) {
	p := newTestPKI(t)
	visible, out := onelineOracleName(t, "VisibleString")
	if out != "d2i failed" {
		t.Fatalf("oracle row VisibleString = %q, want d2i failed", out)
	}
	bad := selfSignedCA(t, visible)
	data := encodeP12(t, pkcs12.Modern2023, p.Key, p.Leaf, []*x509.Certificate{bad, p.Inter, p.Root}, "")
	_, chain, err := LoadPKCS12(data, "")
	if err == nil {
		t.Fatal("LoadPKCS12 succeeded on undecodable CA certificate")
	}
	// When Go's x509 parser accepts VisibleString (Go 1.27+), LoadPKCS12
	// rejects it in checkNames with ErrNoCertificate naming certificate 2.
	// On Go 1.26, go-pkcs12's own x509.ParseCertificate rejects it first.
	if _, parseErr := x509.ParseCertificate(bad.Raw); parseErr == nil {
		if !errors.Is(err, ErrNoCertificate) || !strings.Contains(err.Error(), "certificate 2") {
			t.Fatalf("err = %v, want ErrNoCertificate naming certificate 2", err)
		}
	}
	if chain != nil {
		t.Error("chain returned with an error")
	}
}

func TestLoadPKCS12WrongPassword(t *testing.T) {
	p := newTestPKI(t)
	data := encodeP12(t, pkcs12.Modern2023, p.Key, p.Leaf, []*x509.Certificate{p.Inter, p.Root}, "right")
	for _, pw := range []string{"wrong", ""} {
		_, _, err := LoadPKCS12(data, pw)
		if !errors.Is(err, ErrPassword) {
			t.Fatalf("LoadPKCS12(%q): err = %v, want ErrPassword", pw, err)
		}
		msg := err.Error()
		if strings.Contains(msg, "right") || (pw != "" && strings.Contains(msg, pw)) {
			t.Errorf("error message %q contains a password", msg)
		}
	}
}

func TestLoadPKCS12KeyOnly(t *testing.T) {
	t.Skip("fixture phase: key-only .p12 from tqsl")
}

func TestLoadPKCS12ErrorMapping(t *testing.T) {
	notImpl := pkcs12.NotImplementedError("only password-protected PFX is implemented")
	other := errors.New("pkcs12: error reading P12 data: asn1: syntax error")
	tests := []struct {
		name string
		in   error
		want error
		keep error
	}{
		{"incorrect password", pkcs12.ErrIncorrectPassword, ErrPassword, pkcs12.ErrIncorrectPassword},
		{"wrapped incorrect password", fmt.Errorf("x: %w", pkcs12.ErrIncorrectPassword), ErrPassword, pkcs12.ErrIncorrectPassword},
		{"no MAC", errors.New("pkcs12: no MAC in data"), ErrUnprotected, nil},
		{"certificate missing", errors.New("pkcs12: certificate missing"), ErrNoCertificate, nil},
		{"private key missing", errors.New("pkcs12: private key missing"), ErrNoKey, nil},
		// Unmatched errors keep go-pkcs12's error and wrap no gabbi sentinel.
		{"decryption", pkcs12.ErrDecryption, nil, pkcs12.ErrDecryption},
		{"not implemented", notImpl, nil, notImpl},
		{"other", other, nil, other},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := mapPKCS12Error(tt.in)
			if tt.want != nil && !errors.Is(got, tt.want) {
				t.Errorf("mapPKCS12Error(%v) = %v, want it to wrap %v", tt.in, got, tt.want)
			}
			if tt.want == nil {
				for _, s := range certSentinels {
					if errors.Is(got, s) {
						t.Errorf("mapPKCS12Error(%v) = %v, wraps sentinel %v, want none", tt.in, got, s)
					}
				}
			}
			if tt.keep != nil && !errors.Is(got, tt.keep) {
				t.Errorf("mapPKCS12Error(%v) = %v, want it to keep %v", tt.in, got, tt.keep)
			}
			if !strings.Contains(got.Error(), tt.in.Error()) {
				t.Errorf("mapPKCS12Error(%v) = %q, want it to include the original message", tt.in, got)
			}
		})
	}
	var ni pkcs12.NotImplementedError
	if !errors.As(mapPKCS12Error(notImpl), &ni) {
		t.Error("errors.As cannot recover pkcs12.NotImplementedError")
	}
}

func TestLoadPKCS12KeyErrors(t *testing.T) {
	p := newTestPKI(t)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecLeaf := newTestCert(t, p.Inter, p.InterKey, ecKey.Public(), defaultTestCertFields())
	bigKey := newTestKeyBits(t, 2048)
	bigLeaf := newTestCert(t, p.Inter, p.InterKey, bigKey.Public(), defaultTestCertFields())
	other := newTestKey(t)
	f := defaultTestCertFields()
	f.Callsign = ""
	noCall := newTestCert(t, p.Inter, p.InterKey, p.Key.Public(), f)

	tests := []struct {
		name string
		key  any
		leaf *x509.Certificate
		want error
	}{
		{"ECDSA key", ecKey, ecLeaf, ErrUnsupportedKey},
		{"RSA-2048 key", bigKey, bigLeaf, ErrUnsupportedKey},
		{"key matches no cert", other, p.Leaf, ErrCertMismatch},
		{"no AROcallsign", p.Key, noCall, ErrNoCertificate},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := encodeP12(t, pkcs12.Modern2023, tt.key, tt.leaf, []*x509.Certificate{p.Inter, p.Root}, "")
			_, chain, err := LoadPKCS12(data, "")
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if chain != nil {
				t.Error("chain returned with an error")
			}
		})
	}
}

func TestLoadPKCS12Garbage(t *testing.T) {
	for _, data := range [][]byte{nil, {}, []byte("not a pfx"), {0x30, 0x03, 0x02, 0x01, 0x03}} {
		_, _, err := LoadPKCS12(data, "")
		if err == nil {
			t.Errorf("LoadPKCS12(%x): err = nil, want an error", data)
			continue
		}
		if errors.Is(err, ErrNoCertificate) {
			t.Errorf("LoadPKCS12(%x): err = %v, want a decode error, not ErrNoCertificate", data, err)
		}
	}
}

// certSentinels are the gabbi sentinels LoadPKCS12 can return.
var certSentinels = []error{ErrPassword, ErrUnprotected, ErrNoCertificate, ErrNoKey, ErrUnsupportedKey, ErrCertMismatch}

// otherSigner is a crypto.Signer whose public key is not RSA.
type otherSigner struct{ crypto.Signer }

func TestNewCredentialKeyChecks(t *testing.T) {
	p := newTestPKI(t)
	cert, err := ParseCertificate(p.Leaf)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bigKey := newTestKeyBits(t, 2048)
	bigCert, err := ParseCertificate(newTestCert(t, p.Inter, p.InterKey, bigKey.Public(), defaultTestCertFields()))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		cert   *Certificate
		signer crypto.Signer
		want   error
	}{
		{"ECDSA signer", cert, otherSigner{ecKey}, ErrUnsupportedKey},
		{"RSA-2048 signer", bigCert, bigKey, ErrUnsupportedKey},
		{"RSA-2048 signer, RSA-1024 cert", cert, bigKey, ErrUnsupportedKey},
		{"mismatched RSA-1024", cert, newTestKey(t), ErrCertMismatch},
		{"nil signer", cert, nil, ErrNoKey},
		{"nil cert", nil, p.Key, ErrNoCertificate},
		{"cert without X509", &Certificate{}, p.Key, ErrNoCertificate},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewCredential(tt.cert, tt.signer)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}

	cred, err := NewCredential(cert, p.Key)
	if err != nil {
		t.Fatalf("NewCredential: %v", err)
	}
	if cred.Cert != cert || cred.Signer != crypto.Signer(p.Key) {
		t.Error("Credential does not hold the inputs")
	}
}

// TestNewTestCredential checks the shared helper that later tests build on.
func TestNewTestCredential(t *testing.T) {
	cred := newTestCredential(t)
	if cred.Cert.Callsign != "KF0TST" || cred.Cert.DXCC != 291 {
		t.Fatalf("Cert = %+v", cred.Cert)
	}
	if !cred.Cert.X509.PublicKey.(interface{ Equal(crypto.PublicKey) bool }).Equal(cred.Signer.Public()) {
		t.Fatal("Signer does not match the certificate")
	}
}

// FuzzLoadPKCS12 has no files under testdata/fuzz: a corpus file would be a
// committed private key, so f.Add builds its seeds with throwaway keys.
func FuzzLoadPKCS12(f *testing.F) {
	p := newTestPKI(f)
	cas := []*x509.Certificate{p.Inter, p.Root}
	f.Add(encodeP12(f, pkcs12.Modern2023, p.Key, p.Leaf, cas, ""), "")
	f.Add(encodeP12(f, pkcs12.Modern2023, p.Key, p.Leaf, cas, "pässwörd"), "pässwörd")
	f.Add(encodeP12(f, pkcs12.LegacyDES, p.Key, p.Leaf, cas, ""), "")
	f.Add(encodeP12(f, pkcs12.Passwordless, p.Key, p.Leaf, cas, ""), "")
	f.Add(encodeP12(f, pkcs12.Passwordless, p.Key, p.Leaf, cas, ""), "spare")
	// Invariant: no panic, and either a non-nil error or a complete
	// credential. A decoding failure wraps go-pkcs12's own error and no gabbi
	// sentinel, so errors need not wrap one.
	f.Fuzz(func(t *testing.T, data []byte, password string) {
		cred, chain, err := LoadPKCS12(data, password)
		if err != nil {
			if chain != nil || cred.Cert != nil || cred.Signer != nil {
				t.Fatalf("error %v returned with non-zero results", err)
			}
			return
		}
		if cred.Cert == nil || cred.Signer == nil || cred.Cert.Callsign == "" {
			t.Fatalf("success with incomplete credential: %+v", cred)
		}
		for _, c := range chain {
			if c == nil {
				t.Fatal("nil certificate in chain")
			}
		}
	})
}
