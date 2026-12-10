package gabbi

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"testing"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// Line numbers in comments refer to TrustedQSL at commit 9b30153 (2.8.8):
// https://sourceforge.net/p/trustedqsl/tqsl/ci/9b301538a7b8b2766917ef23d344840686138e1f/tree/

// pemCert returns c as one PEM CERTIFICATE block.
func pemCert(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// certEl returns a <name> element holding body, as tqsl_importTQSLFile reads
// it (location.cpp:4309-4335).
func certEl(name, body string) string {
	return "<" + name + ">\n" + body + "</" + name + ">\n"
}

// tq6Doc wraps cert elements and any extra <tqsldata> children in the .tq6
// layout: <tqsldata><tqslcerts>...</tqslcerts>...</tqsldata>
// (location.cpp:4302-4308).
func tq6Doc(certs, extra string) []byte {
	return []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<tqsldata>\n<tqslcerts>\n" +
		certs + "</tqslcerts>\n" + extra + "</tqsldata>\n")
}

// tq6PKI is a test PKI with a second user certificate under the same CA.
type tq6PKI struct {
	*testPKI
	Key2  crypto.Signer
	Leaf2 *x509.Certificate
}

func newTQ6PKI(t testing.TB) *tq6PKI {
	t.Helper()
	p := &tq6PKI{testPKI: newTestPKI(t)}
	k := newTestKey(t)
	f := defaultTestCertFields()
	f.Callsign = "KF0TS2"
	p.Key2, p.Leaf2 = k, newTestCert(t, p.Inter, p.InterKey, k.Public(), f)
	return p
}

func sameCerts(t *testing.T, what string, got, want []*x509.Certificate) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%s: got %d certificates, want %d", what, len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].Raw, want[i].Raw) {
			t.Errorf("%s[%d] is %s, want %s", what, i, got[i].Subject, want[i].Subject)
		}
	}
}

// TQSL reads the root, CA and user cert elements by name, whatever their
// order in the file, and keeps document order within each name: the XML
// children live in a multimap (location.cpp:4309-4335). The file is opened
// through gzopen, which reads gzip and plain text alike (xml.cpp:116,130).
func TestParseTQ6Layout(t *testing.T) {
	p := newTQ6PKI(t)
	doc := tq6Doc(
		certEl("usercert", pemCert(p.Leaf))+
			certEl("rootcert", pemCert(p.Root))+
			certEl("cacert", pemCert(p.Inter))+
			certEl("usercert", pemCert(p.Leaf2)), "")

	for name, data := range map[string][]byte{"plain": doc, "gzip": gzipBytes(t, doc)} {
		t.Run(name, func(t *testing.T) {
			tq6, err := ParseTQ6(bytes.NewReader(data))
			if err != nil {
				t.Fatalf("ParseTQ6: %v", err)
			}
			sameCerts(t, "Roots", tq6.Roots, []*x509.Certificate{p.Root})
			sameCerts(t, "CAs", tq6.CAs, []*x509.Certificate{p.Inter})
			sameCerts(t, "Users", tq6.Users, []*x509.Certificate{p.Leaf, p.Leaf2})
			if tq6.Config != nil {
				t.Errorf("Config = %v, want nil without <tqslconfig>", tq6.Config)
			}
		})
	}
}

// PEM_read_bio_X509 reads only the first certificate in the element
// (openssl_cert.cpp:424).
func TestParseTQ6FirstPEMOnly(t *testing.T) {
	p := newTQ6PKI(t)
	doc := tq6Doc(certEl("usercert", pemCert(p.Leaf)+pemCert(p.Leaf2)), "")
	tq6, err := ParseTQ6(bytes.NewReader(doc))
	if err != nil {
		t.Fatalf("ParseTQ6: %v", err)
	}
	sameCerts(t, "Users", tq6.Users, []*x509.Certificate{p.Leaf})
}

// PEM_read_bio_X509 skips any text before -----BEGIN (openssl_cert.cpp:424).
func TestParseTQ6LeadingText(t *testing.T) {
	p := newTQ6PKI(t)
	doc := tq6Doc(certEl("rootcert", "Subject: go-gabbi Test Root CA\nsome notes\n"+pemCert(p.Root)), "")
	tq6, err := ParseTQ6(bytes.NewReader(doc))
	if err != nil {
		t.Fatalf("ParseTQ6: %v", err)
	}
	sameCerts(t, "Roots", tq6.Roots, []*x509.Certificate{p.Root})
}

// OpenSSL 3.6.5 reads a certificate after a line starting -----BEGINNING.
func TestParseTQ6IgnoresBeginPrefixInNotes(t *testing.T) {
	p := newTQ6PKI(t)
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}}))
	for _, tt := range []struct {
		name string
		text string
	}{
		{"before certificate", "-----BEGINNING notes\n" + pemCert(p.Root)},
		{"between blocks", key + "-----BEGINNING notes\n" + pemCert(p.Root)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tq6, err := ParseTQ6(bytes.NewReader(tq6Doc(certEl("rootcert", tt.text), "")))
			if err != nil {
				t.Fatalf("ParseTQ6: %v", err)
			}
			sameCerts(t, "Roots", tq6.Roots, []*x509.Certificate{p.Root})
		})
	}
}

// OpenSSL 3.6.5 PEM_read_bio_X509 skips incomplete BEGIN lines and lines
// with trailing non-whitespace junk; TrustedQSL calls it once
// (openssl_cert.cpp:424-425).
func TestParseTQ6SkipsMalformedBeginLines(t *testing.T) {
	p := newTQ6PKI(t)
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}}))
	for _, line := range []struct {
		name string
		text string
	}{
		{"missing delimiter", "-----BEGIN CERTIFICATE\n"},
		{"short delimiter", "-----BEGIN CERTIFICATE----\n"},
		{"trailing junk", "-----BEGIN CERTIFICATE-----junk\n"},
		{"noncertificate trailing junk", "-----BEGIN PUBLIC KEY-----junk\n"},
	} {
		for _, prefix := range []struct {
			name string
			text string
		}{{"before certificate", ""}, {"between blocks", key}} {
			t.Run(line.name+"/"+prefix.name, func(t *testing.T) {
				doc := tq6Doc(certEl("usercert", prefix.text+line.text+pemCert(p.Leaf)), "")
				tq6, err := ParseTQ6(bytes.NewReader(doc))
				if err != nil {
					t.Fatalf("ParseTQ6: %v", err)
				}
				sameCerts(t, "Users", tq6.Users, []*x509.Certificate{p.Leaf})
			})
		}
	}
}

// Complete BEGIN lines start a block even with trailing whitespace, an
// empty label or an extra dash (direct OpenSSL 3.6.5 probe).
func TestParseTQ6RejectsMalformedCompleteBlocks(t *testing.T) {
	p := newTQ6PKI(t)
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1, 2, 3}}))
	for _, line := range []struct {
		name string
		text string
	}{
		{"space", "-----BEGIN CERTIFICATE----- \n"},
		{"tab", "-----BEGIN CERTIFICATE-----\t\n"},
		{"extra dash", "-----BEGIN CERTIFICATE------\n"},
		{"empty label", "-----BEGIN -----\n"},
		{"junk ending in delimiter", "-----BEGIN CERTIFICATE-----junk-----\n"},
	} {
		for _, prefix := range []struct {
			name string
			text string
		}{{"before certificate", ""}, {"between blocks", key}} {
			t.Run(line.name+"/"+prefix.name, func(t *testing.T) {
				doc := tq6Doc(certEl("usercert", prefix.text+line.text+pemCert(p.Leaf)), "")
				if _, err := ParseTQ6(bytes.NewReader(doc)); !errors.Is(err, ErrTQ6) {
					t.Errorf("ParseTQ6 error = %v, want ErrTQ6", err)
				}
			})
		}
	}
}

// PEM_read_bio_X509 (openssl_cert.cpp:424) skips PEM blocks whose label is
// not a certificate label and reads on (OpenSSL master
// crypto/pem/pem_lib.c:239-259, check_pem at 128-200).
func TestParseTQ6SkipsNonCertificateBlocks(t *testing.T) {
	p := newTQ6PKI(t)
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte{1, 2, 3}}))
	pub := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: []byte{4, 5, 6}}))
	tq6, err := ParseTQ6(bytes.NewReader(tq6Doc(certEl("usercert", key+pub+pemCert(p.Leaf)), "")))
	if err != nil {
		t.Fatalf("ParseTQ6: %v", err)
	}
	sameCerts(t, "Users", tq6.Users, []*x509.Certificate{p.Leaf})
}

// PEM_read_bio_X509 accepts the old "X509 CERTIFICATE" PEM label as well as
// "CERTIFICATE" (check_pem, OpenSSL master crypto/pem/pem_lib.c:128-200).
func TestParseTQ6X509CertificateType(t *testing.T) {
	p := newTQ6PKI(t)
	old := string(pem.EncodeToMemory(&pem.Block{Type: "X509 CERTIFICATE", Bytes: p.Root.Raw}))
	tq6, err := ParseTQ6(bytes.NewReader(tq6Doc(certEl("rootcert", old), "")))
	if err != nil {
		t.Fatalf("ParseTQ6: %v", err)
	}
	sameCerts(t, "Roots", tq6.Roots, []*x509.Certificate{p.Root})
}

// testdata/config-11.34.tq6 is config.tq6 as LoTW served it: a <tqsldata>
// wrapper holding only a <tqslconfig> (location.cpp:4344).
func TestParseTQ6RealLoTWConfig(t *testing.T) {
	tq6, err := ParseTQ6(bytes.NewReader(readTestdata(t, "config-11.34.tq6")))
	if err != nil {
		t.Fatalf("ParseTQ6: %v", err)
	}
	if major, minor := tq6.Config.Version(); major != 11 || minor != 34 {
		t.Errorf("Config.Version() = %d.%d, want 11.34", major, minor)
	}
	if len(tq6.Roots)+len(tq6.CAs)+len(tq6.Users) != 0 {
		t.Errorf("Roots = %d, CAs = %d, Users = %d, want none", len(tq6.Roots), len(tq6.CAs), len(tq6.Users))
	}
}

// An optional <tqslconfig> child of <tqsldata> is the configuration
// (location.cpp:4344). It goes through the same decoder as ParseConfig,
// so the minimum version applies.
func TestParseTQ6Config(t *testing.T) {
	p := newTQ6PKI(t)
	certs := certEl("usercert", pemCert(p.Leaf))
	cfg := string(readTestdata(t, "config-11.35.xml"))

	tq6, err := ParseTQ6(bytes.NewReader(gzipBytes(t, tq6Doc(certs, cfg))))
	if err != nil {
		t.Fatalf("ParseTQ6: %v", err)
	}
	if major, minor := tq6.Config.Version(); major != 11 || minor != 35 {
		t.Errorf("Config.Version() = %d.%d, want 11.35", major, minor)
	}
	sameCerts(t, "Users", tq6.Users, []*x509.Certificate{p.Leaf})

	old := strings.Replace(cfg, `minorversion="35"`, `minorversion="31"`, 1)
	if _, err := ParseTQ6(bytes.NewReader(tq6Doc(certs, old))); !errors.Is(err, ErrConfigOutdated) {
		t.Errorf("11.31 config: err = %v, want ErrConfigOutdated", err)
	}
}

// tq6BombStream is a gzip .tq6 that opens an element and then decompresses
// to more than 4 MiB of spaces, so only the size cap can stop it.
func tq6BombStream(t testing.TB, open string) []byte {
	t.Helper()
	var buf bytes.Buffer
	buf.WriteString(open)
	buf.Write(bytes.Repeat([]byte(" "), 5<<20))
	return gzipBytes(t, buf.Bytes())
}

// TestParseTQ6Errors: a root or CA that fails to parse is an error. TQSL only
// logs it (location.cpp:4314-4325); a user cert failure fails the import
// there too (4329-4333). A file whose root is not <tqsldata> is a syntax error
// (4302-4306).
func TestParseTQ6Errors(t *testing.T) {
	p := newTQ6PKI(t)
	truncated := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Root.Raw[:len(p.Root.Raw)-10]}))
	badDER := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte{0x30, 0x03, 0x02, 0x01, 0x01}}))

	tests := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"wrong root", []byte(`<tqslconfig majorversion="11" minorversion="35" />`)},
		{"bad XML", []byte(`<tqsldata><tqslcerts><rootcert>`)},
		{"trailing garbage", append(tq6Doc("", ""), "<"...)},
		{"rootcert without PEM", tq6Doc(certEl("rootcert", "no certificate here\n"), "")},
		{"cacert without PEM", tq6Doc(certEl("cacert", ""), "")},
		{"usercert without PEM", tq6Doc(certEl("usercert", "-----BEGIN CERTIFICATE-----\n"), "")},
		{"malformed DER", tq6Doc(certEl("cacert", badDER), "")},
		{"truncated root", tq6Doc(certEl("rootcert", truncated), "")},
		{"truncated gzip", gzipBytes(t, tq6Doc(certEl("rootcert", pemCert(p.Root)), ""))[:40]},
		{"bad config", tq6Doc("", `<tqslconfig majorversion="11" minorversion="35"></tqslconfig>`)},
		// PEM_read_bio_X509 (openssl_cert.cpp:424) fails on a block that is
		// malformed as PEM and does not move on (OpenSSL master
		// crypto/pem/pem_lib.c:239-259), and fails when the first certificate
		// block's DER does not parse.
		{"corrupt first cert block, valid second", tq6Doc(certEl("rootcert",
			"-----BEGIN CERTIFICATE-----\n!!!! not base64 !!!!\n-----END CERTIFICATE-----\n"+pemCert(p.Root)), "")},
		{"corrupt noncertificate block, valid second", tq6Doc(certEl("rootcert",
			"-----BEGIN PUBLIC KEY-----\n!!!!\n-----END PUBLIC KEY-----\n"+pemCert(p.Root)), "")},
		{"wrong end label, valid second", tq6Doc(certEl("rootcert",
			"-----BEGIN CERTIFICATE-----\nMIIB\n-----END PUBLIC KEY-----\n"+pemCert(p.Root)), "")},
		{"BEGIN without END, valid second", tq6Doc(certEl("rootcert",
			"-----BEGIN CERTIFICATE-----\nMIIB\n"+pemCert(p.Root)), "")},
		{"first cert block bad DER, valid second", tq6Doc(certEl("rootcert", badDER+pemCert(p.Root)), "")},
		{"only non-certificate blocks", tq6Doc(certEl("rootcert",
			string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{1}}))), "")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tq6, err := ParseTQ6(bytes.NewReader(tt.data))
			if err == nil {
				t.Fatalf("ParseTQ6 succeeded (%+v), want error", tq6)
			}
			if tq6 != nil {
				t.Errorf("ParseTQ6 returned %+v with an error", tq6)
			}
			if !errors.Is(err, ErrTQ6) {
				t.Errorf("err = %v, want ErrTQ6", err)
			}
		})
	}

	// A decompression bomb hits the cap ParseConfig uses, whether it sits
	// in the certificates or in the configuration.
	for _, open := range []string{
		"<tqsldata><tqslcerts><rootcert>",
		`<tqsldata><tqslconfig majorversion="11" minorversion="35">`,
	} {
		t.Run("gzip bomb "+open, func(t *testing.T) {
			_, err := ParseTQ6(bytes.NewReader(tq6BombStream(t, open)))
			if !errors.Is(err, errConfigTooLarge) || !strings.Contains(err.Error(), "4 MiB") {
				t.Errorf("err = %v, want the 4 MiB cap error", err)
			}
		})
	}
}

func TestParseTQ6NilReader(t *testing.T) {
	if _, err := ParseTQ6(nil); !errors.Is(err, ErrTQ6) {
		t.Errorf("err = %v, want ErrTQ6", err)
	}
}

func TestParseTQ6ReadError(t *testing.T) {
	_, err := ParseTQ6(errReader{})
	if !errors.Is(err, ErrTQ6) || !strings.Contains(err.Error(), "disk on fire") {
		t.Errorf("err = %v, want ErrTQ6 wrapping the read error", err)
	}
}

// pemRows is the number of texts in testdata/pem/openssl.txt.
const pemRows = 88

// pemDifferences holds the rows of testdata/pem/openssl.txt where
// firstPEMCert differs from PEM_read_bio_X509, by label, with firstPEMCert's
// result.
var pemDifferences = map[string]string{
	// With PEM_FLAG_EAY_COMPATIBLE, OpenSSL strips trailing bytes that
	// compare <= ' ' as char (pem_lib.c, sanitize_line). Where char is
	// signed, as on x86-64 where openssl.txt was made, that includes every
	// byte from 0x80, so the line reads as base64; where char is unsigned,
	// as on arm64, it does not. firstPEMCert keeps the byte, as an
	// unsigned-char build does, and the base64 decode fails.
	"byte 0xE9 at the end of a body line": "FAIL",
	// OpenSSL returns the certificate and ignores bytes after it in the
	// block. A line that happens to be base64, such as "junk", adds such
	// bytes. firstPEMCert refuses them, as x509.ParseCertificate does
	// ("trailing data").
	"DER followed by three zero bytes":         "FAIL",
	"DER followed by a second copy of the DER": "FAIL",
	"DER followed by 48 bytes of 0xFF":         "FAIL",
	"valid base64 line before END":             "FAIL",
	// OpenSSL returns the certificate in the lines before a line that begins
	// with '-' and accepts the rest (a '-' line in the middle of the data
	// leaves a truncated DER, and that row fails in both). firstPEMCert hands
	// pem.Decode the whole block, which fails on such a line, or cuts the
	// block at a line that is a BEGIN line and then finds no END.
	"line -junk before END":                                   "FAIL",
	"BEGIN line before END":                                   "FAIL",
	"line -junk, a base64 line, then END":                     "FAIL",
	"END line with leading spaces followed by a second block": "FAIL",
	// OpenSSL strips a UTF-8 byte order mark from the first piece it reads
	// for a block, so it finds a BEGIN line behind one at the start of the
	// text and right after the END line of the block before. firstPEMCert
	// does not strip it and finds no BEGIN line.
	"UTF-8 byte order mark before BEGIN at the start":      "FAIL",
	"UTF-8 byte order mark before BEGIN after a key block": "FAIL",
	// OpenSSL reads and skips a non-certificate block whose header has a
	// line without ':'. pem.Decode reads header lines only while they hold
	// ':', then takes the rest for base64 and fails.
	"key with a Comment header, a line without a colon and a blank line first": "FAIL",
	"key with a header of one line without a colon and a blank line first":     "FAIL",
	"key with a line without a colon, a Comment line and a blank line first":   "FAIL",
}

// xmlCarries reports whether text is plain ASCII that XML character data
// holds unchanged: no '<', '&' or CR, and no control byte but tab and newline.
func xmlCarries(text []byte) bool {
	return !slices.ContainsFunc(text, func(b byte) bool {
		return b == '<' || b == '&' || b == '\r' || b >= 0x80 || b < ' ' && b != '\t' && b != '\n'
	})
}

// TestFirstPEMCertMatchesOpenSSL compares firstPEMCert with the output of
// testdata/pem/pem.c, which runs PEM_read_bio_X509, the call TrustedQSL
// makes on each certificate element (openssl_cert.cpp:424), on each text.
// Texts that XML can carry as they are also go through ParseTQ6.
func TestFirstPEMCertMatchesOpenSSL(t *testing.T) {
	label, n := "", 0
	seen := map[string]bool{}
	for i, line := range strings.Split(string(readTestdata(t, "pem/openssl.txt")), "\n") {
		if strings.HasPrefix(line, "# ") {
			label = line[2:]
			continue
		}
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		text, err := hex.DecodeString(f[0])
		if len(f) != 3 || err != nil || (f[1] != "OK" && f[1] != "FAIL") {
			t.Fatalf("testdata/pem/openssl.txt:%d: malformed line %q", i+1, line)
		}
		n++
		want := f[1]
		_, err = firstPEMCert(string(text))
		got := "OK"
		if err != nil {
			got = "FAIL"
		}
		if d, ok := pemDifferences[label]; ok {
			seen[label] = true
			if got == want {
				t.Errorf("%s: firstPEMCert now matches OpenSSL (%s); remove it from pemDifferences", label, want)
			} else if got != d {
				t.Errorf("%s: firstPEMCert = %s, want the recorded difference %s", label, got, d)
			}
			continue
		}
		if got != want {
			t.Errorf("%s: firstPEMCert = %s (%v), OpenSSL %s (%s)", label, got, err, want, f[2])
		}
		if !xmlCarries(text) {
			continue
		}
		_, err = ParseTQ6(bytes.NewReader(tq6Doc(certEl("usercert", string(text)), "")))
		if (err == nil) != (want == "OK") || err != nil && !errors.Is(err, ErrTQ6) {
			t.Errorf("%s: ParseTQ6 error = %v, OpenSSL %s", label, err, want)
		}
	}
	if n != pemRows {
		t.Fatalf("read %d texts, want %d; update pemRows after regenerating openssl.txt", n, pemRows)
	}
	for l := range pemDifferences {
		if !seen[l] {
			t.Errorf("difference %q has no row in openssl.txt", l)
		}
	}
}

// TestParseTQ6RejectsUndecodableCertificate checks that a certificate
// OpenSSL cannot decode makes ParseTQ6 fail. PEM_read_bio_X509 fails on it
// (openssl_cert.cpp:424-430), and ParseTQ6 treats an unreadable certificate
// as an error in every element. The subject is the "VisibleString" row of
// testdata/oneline/openssl.txt.
func TestParseTQ6RejectsUndecodableCertificate(t *testing.T) {
	p := newTQ6PKI(t)
	visible, out := onelineOracleName(t, "VisibleString")
	if out != "d2i failed" {
		t.Fatalf("oracle row VisibleString = %q, want d2i failed", out)
	}
	arrl, _ := onelineOracleName(t, "ARRL issuer")
	for _, tt := range []struct {
		el   string
		cert *x509.Certificate
	}{
		{"cacert", selfSignedCA(t, visible)},
		{"usercert", certWithNames(t, arrl, visible, 5)},
	} {
		t.Run(tt.el, func(t *testing.T) {
			doc := tq6Doc(certEl("rootcert", pemCert(p.Root))+certEl(tt.el, pemCert(tt.cert)), "")
			tq6, err := ParseTQ6(bytes.NewReader(doc))
			if !errors.Is(err, ErrTQ6) || tq6 != nil {
				t.Fatalf("ParseTQ6 = %v, %v; want ErrTQ6", tq6, err)
			}
		})
	}
}

// TestParseTQ6NoUsers: a file with no usercert is valid. TQSL needs at least
// one certificate element of any kind (foundcerts, location.cpp:4312) or a
// config.
func TestParseTQ6NoUsers(t *testing.T) {
	p := newTQ6PKI(t)
	tq6, err := ParseTQ6(bytes.NewReader(tq6Doc(certEl("rootcert", pemCert(p.Root)), "")))
	if err != nil {
		t.Fatalf("ParseTQ6: %v", err)
	}
	sameCerts(t, "Roots", tq6.Roots, []*x509.Certificate{p.Root})
	if len(tq6.CAs) != 0 || len(tq6.Users) != 0 {
		t.Errorf("CAs = %d, Users = %d, want none", len(tq6.CAs), len(tq6.Users))
	}
}

// TQSL pairs a user certificate with a pending key on the public key alone
// (tqsl_find_matching_key, EVP_PKEY_cmp, openssl_cert.cpp:5162).
func TestPair(t *testing.T) {
	p := newTQ6PKI(t)
	users := []*x509.Certificate{p.Leaf, p.Leaf2}

	t.Run("matches second", func(t *testing.T) {
		cred, err := Pair(users, p.Key2)
		if err != nil {
			t.Fatalf("Pair: %v", err)
		}
		if !bytes.Equal(cred.Cert.X509.Raw, p.Leaf2.Raw) {
			t.Errorf("paired %s, want %s", cred.Cert.X509.Subject, p.Leaf2.Subject)
		}
		if cred.Cert.Callsign != "KF0TS2" {
			t.Errorf("Callsign = %q, want KF0TS2", cred.Cert.Callsign)
		}
		if cred.Signer != p.Key2 {
			t.Error("Signer is not the key passed in")
		}
	})
	t.Run("foreign key", func(t *testing.T) {
		if _, err := Pair(users, newTestKey(t)); !errors.Is(err, ErrCertMismatch) {
			t.Errorf("err = %v, want ErrCertMismatch", err)
		}
	})
	t.Run("no users", func(t *testing.T) {
		if _, err := Pair(nil, p.Key); !errors.Is(err, ErrCertMismatch) {
			t.Errorf("err = %v, want ErrCertMismatch", err)
		}
	})
	t.Run("nil entries", func(t *testing.T) {
		cred, err := Pair([]*x509.Certificate{nil, p.Leaf}, p.Key)
		if err != nil || !bytes.Equal(cred.Cert.X509.Raw, p.Leaf.Raw) {
			t.Errorf("Pair = %v, %v; want the first user", cred.Cert, err)
		}
	})
	t.Run("nil key", func(t *testing.T) {
		if _, err := Pair(users, nil); !errors.Is(err, ErrNoKey) {
			t.Errorf("err = %v, want ErrNoKey", err)
		}
		// A typed nil *rsa.PrivateKey panics in Public().
		if _, err := Pair(users, (*rsa.PrivateKey)(nil)); !errors.Is(err, ErrNoKey) {
			t.Errorf("typed nil: err = %v, want ErrNoKey", err)
		}
	})
	t.Run("zero rsa key", func(t *testing.T) {
		// Its Public() has a nil N, which rsa.PublicKey.Equal dereferences.
		if _, err := Pair(users, &rsa.PrivateKey{}); !errors.Is(err, ErrUnsupportedKey) {
			t.Errorf("err = %v, want ErrUnsupportedKey", err)
		}
	})
	t.Run("RSA-2048", func(t *testing.T) {
		// TQSL cannot sign with more than 1024 bits (location.cpp:3826).
		big := newTestKeyBits(t, 2048)
		leaf := newTestCert(t, p.Inter, p.InterKey, big.Public(), defaultTestCertFields())
		if _, err := Pair([]*x509.Certificate{leaf}, big); !errors.Is(err, ErrUnsupportedKey) {
			t.Errorf("err = %v, want ErrUnsupportedKey", err)
		}
	})
	t.Run("no AROcallsign", func(t *testing.T) {
		// TQSL rejects a user cert without one (openssl_cert.cpp:2955).
		f := defaultTestCertFields()
		f.Callsign = ""
		leaf := newTestCert(t, p.Inter, p.InterKey, p.Key.Public(), f)
		if _, err := Pair([]*x509.Certificate{leaf}, p.Key); !errors.Is(err, ErrNoCertificate) {
			t.Errorf("err = %v, want ErrNoCertificate", err)
		}
	})
}

func TestExportPKCS12RoundTrip(t *testing.T) {
	p := newTQ6PKI(t)
	cred, err := Pair([]*x509.Certificate{p.Leaf}, p.Key)
	if err != nil {
		t.Fatal(err)
	}
	chain := []*x509.Certificate{p.Inter, p.Root}
	for _, pw := range []string{"", "pässwörd"} {
		t.Run(pw, func(t *testing.T) {
			data, err := ExportPKCS12(cred, chain, pw)
			if err != nil {
				t.Fatalf("ExportPKCS12: %v", err)
			}
			got, gotChain, err := LoadPKCS12(data, pw)
			if err != nil {
				t.Fatalf("LoadPKCS12: %v", err)
			}
			if !bytes.Equal(got.Cert.X509.Raw, p.Leaf.Raw) {
				t.Error("leaf differs")
			}
			sameCerts(t, "chain", gotChain, chain)
			if !p.Key.PublicKey.Equal(got.Signer.Public()) {
				t.Error("signer public key differs")
			}
		})
	}
	t.Run("nil chain", func(t *testing.T) {
		// Root and CA bags are optional to TQSL: it imports whatever it
		// collected (openssl_cert.cpp:2943-2945, 3161-3172).
		data, err := ExportPKCS12(cred, nil, "")
		if err != nil {
			t.Fatalf("ExportPKCS12: %v", err)
		}
		_, gotChain, err := LoadPKCS12(data, "")
		if err != nil || len(gotChain) != 0 {
			t.Errorf("LoadPKCS12 = %d chain certs, %v; want none", len(gotChain), err)
		}
	})
}

// TQSL's import fails without a MAC (PKCS12_verify_mac,
// openssl_cert.cpp:2874) and rejects a plain keyBag, so the key must be
// shrouded (3104-3107). LoadPKCS12 retries a MAC-less file without the
// password, so a wrong password failing with ErrPassword proves the MAC is
// there. The shrouded key comes from go-pkcs12's Modern2023 encoder
// (pkcs12.go:700-708).
func TestExportPKCS12Structure(t *testing.T) {
	cred := newTestCredential(t)
	for _, pw := range []string{"", "pässwörd"} {
		t.Run(pw, func(t *testing.T) {
			data, err := ExportPKCS12(cred, nil, pw)
			if err != nil {
				t.Fatalf("ExportPKCS12: %v", err)
			}
			_, _, err = LoadPKCS12(data, pw+"wrong")
			if !errors.Is(err, ErrPassword) || !errors.Is(err, pkcs12.ErrIncorrectPassword) {
				t.Errorf("wrong password: err = %v, want ErrPassword wrapping pkcs12.ErrIncorrectPassword", err)
			}
		})
	}
}

// opaqueSigner hides the concrete key type, like a KMS or HSM signer.
type opaqueSigner struct{ crypto.Signer }

func TestExportPKCS12KeyTypes(t *testing.T) {
	cred := newTestCredential(t)
	other := newTestCredential(t)
	tests := []struct {
		name string
		cred Credential
		want error
	}{
		{"opaque signer", Credential{Cert: cred.Cert, Signer: opaqueSigner{cred.Signer}}, ErrUnsupportedKey},
		{"wrong key", Credential{Cert: cred.Cert, Signer: other.Signer}, ErrCertMismatch},
		{"zero credential", Credential{}, ErrNoCertificate},
		{"nil X509", Credential{Cert: &Certificate{}, Signer: cred.Signer}, ErrNoCertificate},
		{"nil signer", Credential{Cert: cred.Cert}, ErrNoKey},
		{"typed nil signer", Credential{Cert: cred.Cert, Signer: (*rsa.PrivateKey)(nil)}, ErrNoKey},
		// The public half matches the certificate, but there is no private
		// key to marshal.
		{"public-only rsa key", Credential{Cert: cred.Cert,
			Signer: &rsa.PrivateKey{PublicKey: cred.Signer.(*rsa.PrivateKey).PublicKey}}, ErrUnsupportedKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := ExportPKCS12(tt.cred, nil, "")
			if !errors.Is(err, tt.want) {
				t.Errorf("err = %v, want %v", err, tt.want)
			}
			if data != nil {
				t.Errorf("got %d bytes with an error", len(data))
			}
		})
	}
	t.Run("nil chain entry", func(t *testing.T) {
		if _, err := ExportPKCS12(cred, []*x509.Certificate{nil}, ""); err == nil {
			t.Error("ExportPKCS12 accepted a nil chain certificate")
		}
	})
}

func FuzzParseTQ6(f *testing.F) {
	// Seeds live in testdata/fuzz/FuzzParseTQ6, and every text of
	// testdata/pem/openssl.txt that XML carries as it is. The key only feeds
	// Pair.
	p := newTQ6PKI(f)
	for _, line := range strings.Split(string(readTestdata(f, "pem/openssl.txt")), "\n") {
		hexText, _, _ := strings.Cut(line, "\t")
		text, err := hex.DecodeString(hexText)
		if err != nil || !xmlCarries(text) {
			continue
		}
		f.Add(tq6Doc(certEl("usercert", string(text)), ""))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		tq6, err := ParseTQ6(bytes.NewReader(data))
		if err != nil {
			if tq6 != nil {
				t.Fatalf("result %+v returned with error %v", tq6, err)
			}
			if !errors.Is(err, ErrTQ6) {
				t.Fatalf("error does not wrap ErrTQ6: %v", err)
			}
			return
		}
		if tq6 == nil {
			t.Fatal("nil result without an error")
		}
		for _, list := range [][]*x509.Certificate{tq6.Roots, tq6.CAs, tq6.Users} {
			for _, c := range list {
				if c == nil {
					t.Fatal("nil certificate in result")
				}
			}
		}
		tq6.Config.Version()
		_, _ = Pair(tq6.Users, p.Key)
	})
}
