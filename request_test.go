package gabbi

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Expected layout: TrustedQSL 9b30153 src/openssl_cert.cpp:614-717,
// field encoding :4257-4283; provider values src/config.xml:7694-7700.
type requestField struct{ name, value string }

// normalizeRequestGolden keeps the exact reference bytes, including every
// field header and length. Only the two random cryptographic values are
// replaced; their declared lengths and field boundaries must still be valid.
func normalizeRequestGolden(data []byte) ([]byte, error) {
	const prefix = "\ntQSL certificate request\n\n<eoh>\n\n"
	if !bytes.HasPrefix(data, []byte(prefix)) {
		return nil, errors.New("bad request header")
	}
	var out bytes.Buffer
	out.WriteString(prefix)
	pos, csrCount, sigCount := len(prefix), 0, 0
	for pos < len(data) {
		if data[pos] != '<' {
			return nil, fmt.Errorf("bad field at byte %d", pos)
		}
		end := bytes.IndexByte(data[pos:], '>')
		if end < 0 {
			return nil, errors.New("unterminated field")
		}
		end += pos
		name, size, sized := strings.Cut(string(data[pos+1:end]), ":")
		n := 0
		if sized {
			var err error
			n, err = strconv.Atoi(size)
			if err != nil || n < 0 || size != strconv.Itoa(n) {
				return nil, fmt.Errorf("invalid field length %q", size)
			}
		}
		start := end + 1
		if n > len(data)-start || len(data)-start-n < 2 || !bytes.Equal(data[start+n:start+n+2], []byte("\n\n")) {
			return nil, fmt.Errorf("bad length or separator for %s", name)
		}
		out.Write(data[pos:start])
		switch name {
		case "TQSL_CRQ_REQUEST":
			csrCount++
			out.WriteString("[CSR]")
		case "TQSL_CRQ_SIGNATURE":
			sigCount++
			out.WriteString("[SIGNATURE]")
		default:
			out.Write(data[start : start+n])
		}
		out.WriteString("\n\n")
		pos = start + n + 2
	}
	if csrCount != 1 || sigCount > 1 {
		return nil, fmt.Errorf("unexpected CSR/signature counts %d/%d", csrCount, sigCount)
	}
	return out.Bytes(), nil
}

func TestRequestGoldenComparisonRejectsMarkerEncoding(t *testing.T) {
	for _, tc := range []struct{ name, marker string }{
		{"new", "TQSL_CRQ_NEW"},
		{"additional", "TQSL_CRQ_ADDITIONAL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := readTestdata(t, "tq5/"+fixtureVersions()[0]+"/"+tc.name+".tq5")
			want, err := normalizeRequestGolden(fixture)
			if err != nil {
				t.Fatal(err)
			}
			altered := bytes.Replace(fixture, []byte("<"+tc.marker+">"), []byte("<"+tc.marker+":0>"), 1)
			if bytes.Equal(altered, fixture) {
				t.Fatal("fixture marker not found")
			}
			got, err := normalizeRequestGolden(altered)
			if err == nil && bytes.Equal(got, want) {
				t.Fatal("comparison ignored changed marker encoding")
			}
		})
	}
}

func readRequestFields(t testing.TB, data []byte) []requestField {
	t.Helper()
	const prefix = "\ntQSL certificate request\n\n<eoh>\n\n"
	if !bytes.HasPrefix(data, []byte(prefix)) {
		t.Fatal("incorrect request header")
	}
	s := string(data[len(prefix):])
	var fields []requestField
	for len(s) > 0 {
		if s[0] != '<' {
			t.Fatalf("missing field: %q", s)
		}
		end := strings.IndexByte(s, '>')
		if end < 0 {
			t.Fatal("unterminated field")
		}
		name, size, hasSize := strings.Cut(s[1:end], ":")
		n := 0
		if hasSize {
			var err error
			n, err = strconv.Atoi(size)
			if err != nil || n < 0 {
				t.Fatalf("invalid length %q", size)
			}
		}
		s = s[end+1:]
		if n > len(s) || len(s)-n < 2 || s[n:n+2] != "\n\n" {
			t.Fatalf("bad field length or separator %s", name)
		}
		fields = append(fields, requestField{name, s[:n]})
		s = s[n+2:]
	}
	return fields
}

// tq5KnownGaps lists golden cases that should pass and do not yet, each with
// the reason it fails. An entry is deleted when the library is corrected.
var tq5KnownGaps = map[string]string{}

// tq5Differences lists golden cases where BuildRequest refuses on purpose
// what TrustedQSL writes. The golden test checks the fixture and the refusal
// instead of the bytes.
var tq5Differences = map[string]string{
	"longemail": "TrustedQSL keeps a 150-byte email in TQSL_CRQ_EMAIL and leaves it out of the CSR subject",
}

// TestBuildRequestTrustedQSLGolden builds each tq5 case with BuildRequest and
// compares it with the request TrustedQSL wrote, for every fixture version.
func TestBuildRequestTrustedQSLGolden(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	cases := map[string]bool{}
	for _, name := range caseNames(t, "tq5") {
		cases[name] = true
	}
	for _, m := range []struct {
		name string
		keys []string
	}{
		{"tq5KnownGaps", slices.Collect(maps.Keys(tq5KnownGaps))},
		{"tq5Differences", slices.Collect(maps.Keys(tq5Differences))},
	} {
		for _, k := range m.keys {
			if !cases[k] {
				t.Errorf("%s[%q] is not a case in testdata/tq5/cases", m.name, k)
			}
		}
	}
	for _, version := range fixtureVersions() {
		t.Run(version, func(t *testing.T) {
			block, _ := pem.Decode(readTestdata(t, "tq5/"+version+"/signer.pem"))
			if block == nil {
				t.Fatal("invalid fixture certificate")
			}
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			fixtureKey, ok := cert.PublicKey.(*rsa.PublicKey)
			if !ok {
				t.Fatal("fixture certificate key is not RSA")
			}
			key, err := rsa.GenerateKey(rand.Reader, 1024)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				// Best effort: clear accessible private integers. Go and crypto packages
				// can retain internal copies that cannot be explicitly erased.
				clearInt := func(n *big.Int) {
					if n != nil {
						clear(n.Bits())
						n.SetInt64(0)
					}
				}
				clearInt(key.D)
				for _, prime := range key.Primes {
					clearInt(prime)
				}
				clearInt(key.Precomputed.Dp)
				clearInt(key.Precomputed.Dq)
				clearInt(key.Precomputed.Qinv)
				*key = rsa.PrivateKey{}
			})
			signerCert := *cert
			signerCert.PublicKey = &key.PublicKey
			c, err := ParseCertificate(&signerCert)
			if err != nil {
				t.Fatal(err)
			}
			cred, err := NewCredential(c, key)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range caseNames(t, "tq5") {
				t.Run(name, func(t *testing.T) {
					if id, ok := tq5KnownGaps[name]; ok {
						t.Skipf("known gap %s", id)
					}
					r := loadTQ5Case(t, name)
					goldenBytes := readTestdata(t, "tq5/"+version+"/"+name+".tq5")
					gold := readRequestFields(t, goldenBytes)
					if r.Kind != NewRequest {
						r.Signer = &cred
					}
					if why, ok := tq5Differences[name]; ok {
						checkTQ5Difference(t, cfg, version, name, r, gold, why)
						return
					}
					gotBytes, _, err := BuildRequest(cfg, r, Ident{Program: "TQSL", Version: version}, rand.Reader)
					if err != nil {
						t.Fatal(err)
					}
					// The two strings have the same length, so no field length changes.
					gotBytes = bytes.Replace(gotBytes, []byte("Lib: V"+tqslLibVersion), []byte("Lib: V"+version), 1)
					got := readRequestFields(t, gotBytes)
					wantNormalized, err := normalizeRequestGolden(goldenBytes)
					if err != nil {
						t.Fatalf("fixture: %v", err)
					}
					gotNormalized, err := normalizeRequestGolden(gotBytes)
					if err != nil {
						t.Fatalf("generated request: %v", err)
					}
					if !bytes.Equal(gotNormalized, wantNormalized) {
						t.Fatalf("normalized request differs from TrustedQSL\ngot: %q\nwant: %q", gotNormalized, wantNormalized)
					}
					if len(got) != len(gold) {
						t.Fatalf("field counts: got %d want %d", len(got), len(gold))
					}
					for i := range gold {
						if got[i].name != gold[i].name {
							t.Fatalf("field %d: %s vs %s", i, got[i].name, gold[i].name)
						}
						if got[i].name != "TQSL_CRQ_REQUEST" && got[i].name != "TQSL_CRQ_SIGNATURE" && got[i].value != gold[i].value {
							t.Fatalf("%s: %q vs %q", got[i].name, got[i].value, gold[i].value)
						}
					}
					if r.Address2 == "" && (!bytes.Contains(gotBytes, []byte("<TQSL_CRQ_ADDRESS2:0>\n\n")) || !bytes.Contains(goldenBytes, []byte("<TQSL_CRQ_ADDRESS2:0>\n\n"))) {
						t.Fatal("empty field differs from TrustedQSL")
					}
					fixtureCSR, fixtureDER := parseRequestCSR(t, gold)
					builtCSR, builtDER := parseRequestCSR(t, got)
					for _, csr := range []*x509.CertificateRequest{fixtureCSR, builtCSR} {
						if err := csr.CheckSignature(); err != nil {
							t.Fatal(err)
						}
					}
					if !bytes.Equal(fixtureCSR.RawSubject, builtCSR.RawSubject) || fixtureCSR.SignatureAlgorithm != builtCSR.SignatureAlgorithm || len(fixtureCSR.Extensions) != len(builtCSR.Extensions) {
						t.Fatal("CSR subject or algorithm differs")
					}
					if r.Kind != NewRequest {
						// Verify the TrustedQSL signature against the public certificate.
						h := sha1.Sum(fixtureDER)
						goldSig, err := base64.StdEncoding.DecodeString(fieldValue(t, gold, "TQSL_CRQ_SIGNATURE"))
						if err != nil {
							t.Fatal(err)
						}
						if err := rsa.VerifyPKCS1v15(fixtureKey, crypto.SHA1, h[:], goldSig); err != nil {
							t.Fatalf("TrustedQSL signature: %v", err)
						}
						sig, err := base64.StdEncoding.DecodeString(fieldValue(t, got, "TQSL_CRQ_SIGNATURE"))
						if err != nil {
							t.Fatal(err)
						}
						builtHash := sha1.Sum(builtDER)
						expected, err := rsa.SignPKCS1v15(nil, key, crypto.SHA1, builtHash[:])
						if err != nil {
							t.Fatal(err)
						}
						if !bytes.Equal(sig, expected) {
							t.Fatal("signature differs from RSA PKCS#1 v1.5")
						}
					}
				})
			}
		})
	}
}

// checkTQ5Difference checks a case listed in tq5Differences: what the
// fixture holds, and that BuildRequest refuses the request.
func checkTQ5Difference(t *testing.T, cfg *Config, version, name string, r Request, gold []requestField, why string) {
	t.Helper()
	if name != "longemail" {
		t.Fatalf("no check for difference %q: %s", name, why)
	}
	// openssl_cert.cpp:675-677: the emailAddress entry is added with its
	// result ignored. OpenSSL refuses an IA5String over 128 bytes, so the
	// CSR subject has no email while TQSL_CRQ_EMAIL (:634) holds all 150.
	csr, _ := parseRequestCSR(t, gold)
	if subjectEntry(t, csr.RawSubject, oidEmailAddress) != nil {
		t.Errorf("TrustedQSL %s fixture has an emailAddress in the CSR subject", version)
	}
	if subjectEntry(t, csr.RawSubject, oidAROCallsign) == nil || subjectEntry(t, csr.RawSubject, oidCommonName) == nil {
		t.Errorf("TrustedQSL %s fixture lost its callsign or name from the CSR subject", version)
	}
	if got := fieldValue(t, gold, "TQSL_CRQ_EMAIL"); len(got) != 150 || got != r.Email {
		t.Errorf("TQSL_CRQ_EMAIL is %d bytes, want the case's 150-byte email", len(got))
	}
	// go-gabbi does not reproduce the silent omission: an email over 128
	// bytes is an error.
	_, _, err := BuildRequest(cfg, r, Ident{Program: "TQSL", Version: version}, rand.Reader)
	if !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), "Email is 150 bytes, the limit is 128") {
		t.Errorf("BuildRequest on the 150-byte email: %v", err)
	}
}

const (
	oidAROCallsign  = "1.3.6.1.4.1.12348.1.1"
	oidCommonName   = "2.5.4.3"
	oidEmailAddress = "1.2.840.113549.1.9.1"
)

// subjectEntry returns the DER of the RDN holding oid in a DER Name, or nil.
func subjectEntry(t testing.TB, rawName []byte, oid string) []byte {
	t.Helper()
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(rawName, &seq); err != nil || len(rest) != 0 {
		t.Fatalf("bad name: %v", err)
	}
	for rest := seq.Bytes; len(rest) > 0; {
		var set asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &set); err != nil {
			t.Fatal(err)
		}
		var atv struct {
			OID   asn1.ObjectIdentifier
			Value asn1.RawValue
		}
		if _, err := asn1.Unmarshal(set.Bytes, &atv); err != nil {
			t.Fatal(err)
		}
		if atv.OID.String() == oid {
			return set.FullBytes
		}
	}
	return nil
}

// csrNameDiff says what BuildRequest does with a value OpenSSL accepts. When
// as is set, BuildRequest gives the entry of that other row. Otherwise it
// returns an error wrapping ErrInvalidRequest that contains errText.
type csrNameDiff struct{ as, errText, why string }

// csrNameDifferences lists the rows of testdata/csrname/openssl.txt where
// OpenSSL accepts the value and BuildRequest does not give the same entry.
var csrNameDifferences = map[string]csrNameDiff{
	"callsign 21 bytes":  {errText: "Callsign is 21 bytes", why: "TQSL_CERT_REQ.callSign holds 20 bytes (tqsllib.h:48)"},
	"callsign 100 bytes": {errText: "Callsign is 100 bytes", why: "the 20-byte callSign buffer, tqsllib.h:48"},
	"callsign 300 bytes": {errText: "Callsign is 300 bytes", why: "the 20-byte callSign buffer, tqsllib.h:48"},
	"callsign empty": {errText: "Missing parameter: Call Sign",
		why: "tqsl_check_parm refuses an empty callsign (openssl_cert.cpp:544)"},
	"callsign with UTF-8 e acute": {errText: "invalid callsign", why: "go-gabbi's callsign check; TrustedQSL's library has none"},
	"callsign with a lone 0xe9":   {errText: "invalid text", why: "BuildRequest takes text and a lone 0xe9 is not UTF-8"},
	"callsign lower case":         {as: "callsign KF0TST", why: "BuildRequest upper-cases the callsign, as the wizard does (crqwiz.cpp:1575)"},
	"name 64 bytes":               {errText: "Name is 64 bytes", why: "TQSL_CERT_REQ.name holds 60 bytes (tqsllib.h:49)"},
	"name with a lone 0xe9":       {errText: "invalid text", why: "BuildRequest takes text and a lone 0xe9 is not UTF-8"},
}

// csrNameRefused gives, for each row OpenSSL refuses, the text the error
// from BuildRequest must contain. TrustedQSL leaves the entry out of the
// subject and goes on.
var csrNameRefused = map[string]string{
	"name 65 bytes":               "Name is 65 bytes",
	"name 100 bytes":              "Name is 100 bytes",
	"name 33 two-byte characters": "Name is 66 bytes",
	"name empty":                  "Missing parameter: Name",
	"email 129 bytes":             "Email is 129 bytes",
	"email 150 bytes":             "Email is 150 bytes",
	"email 180 bytes":             "Email is 180 bytes",
	"email with UTF-8 e acute":    "email must be IA5",
	"email with a lone 0xe9":      "invalid text",
	"email empty":                 "Missing parameter: Email address",
}

type csrNameRow struct {
	label, kind string
	value, der  []byte
}

func readCSRNameRows(t testing.TB) []csrNameRow {
	t.Helper()
	var rows []csrNameRow
	label := ""
	for i, line := range strings.Split(string(readTestdata(t, "csrname/openssl.txt")), "\n") {
		if strings.HasPrefix(line, "# ") {
			label = line[2:]
			continue
		}
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			t.Fatalf("testdata/csrname/openssl.txt:%d: want 3 tab-separated fields, got %d in %q", i+1, len(f), line)
		}
		value, err := hex.DecodeString(f[1])
		if err != nil {
			t.Fatalf("testdata/csrname/openssl.txt:%d: %v", i+1, err)
		}
		row := csrNameRow{label: label, kind: f[0], value: value}
		if f[2] != "failed" {
			if row.der, err = hex.DecodeString(f[2]); err != nil {
				t.Fatalf("testdata/csrname/openssl.txt:%d: %v", i+1, err)
			}
		}
		rows = append(rows, row)
	}
	return rows
}

// TestBuildRequestSubjectMatchesOpenSSL compares the CSR subject BuildRequest
// writes with testdata/csrname/openssl.txt, which holds what
// X509_NAME_add_entry_by_NID gives for each value as tqsl_createCertRequest
// calls it (openssl_cert.cpp:669-677). Where OpenSSL refuses a value,
// TrustedQSL leaves the entry out of the subject and goes on; BuildRequest
// returns an error instead. The rows in csrNameDifferences are the other
// differences.
func TestBuildRequestSubjectMatchesOpenSSL(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	rows := readCSRNameRows(t)
	if len(rows) < 25 {
		t.Fatalf("read %d rows, want at least 25", len(rows))
	}
	oids := map[string]string{"AROcallsign": oidAROCallsign, "commonName": oidCommonName, "emailAddress": oidEmailAddress}
	entry := map[string][]byte{}
	accepted := map[string]bool{}
	for _, row := range rows {
		if row.der != nil {
			entry[row.label] = subjectEntry(t, row.der, oids[row.kind])
			accepted[row.label] = true
		} else if _, ok := csrNameRefused[row.label]; !ok {
			t.Errorf("row %q is refused by OpenSSL and has no csrNameRefused entry", row.label)
		}
	}
	for label, d := range csrNameDifferences {
		if !accepted[label] {
			t.Errorf("csrNameDifferences[%q] is not a row OpenSSL accepted", label)
		}
		if d.as != "" && !accepted[d.as] {
			t.Errorf("csrNameDifferences[%q] refers to %q, which is not an accepted row", label, d.as)
		}
	}
	for _, row := range rows {
		t.Run(row.label, func(t *testing.T) {
			r := sampleRequest()
			switch row.kind {
			case "AROcallsign":
				r.Callsign = string(row.value)
			case "commonName":
				r.Name = string(row.value)
			case "emailAddress":
				r.Email = string(row.value)
			}
			b, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader)
			wantErr := ""
			if row.der == nil {
				wantErr = csrNameRefused[row.label]
			}
			diff, hasDiff := csrNameDifferences[row.label]
			if hasDiff && diff.as == "" {
				wantErr = diff.errText
			}
			if wantErr != "" {
				if !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), wantErr) {
					t.Fatalf("BuildRequest: %v, want an ErrInvalidRequest error containing %q", err, wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			csr, _ := parseRequestCSR(t, readRequestFields(t, b))
			got := subjectEntry(t, csr.RawSubject, oids[row.kind])
			want := entry[row.label]
			if hasDiff {
				want = entry[diff.as]
				if bytes.Equal(got, entry[row.label]) {
					t.Errorf("BuildRequest now matches OpenSSL; remove %q from csrNameDifferences", row.label)
				}
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("subject entry %x, want %x", got, want)
			}
		})
	}
}

// TestBuildRequestNonASCIISubject pins that BuildRequest writes a non-ASCII
// name as TrustedQSL does, in the encoding below. TrustedQSL passes the
// UTF-8 name to X509_NAME_add_entry_by_NID as MBSTRING_ASC, which reads it
// as Latin-1 (openssl_cert.cpp:672-674), so the CSR commonName holds the
// name's UTF-8 bytes encoded a second time. TQSL_CRQ_NAME keeps the name as
// written. BuildRequest writes the same bytes as the fixtures from both
// TrustedQSL versions.
func TestBuildRequestNonASCIISubject(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	const wantCN = "0c134a6f73c383c2a920c383c291616e64c383c2ba"
	r := loadTQ5Case(t, "nonascii")
	if r.Name != "José Ñandú" {
		t.Fatalf("case name %q", r.Name)
	}
	b, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	built := readRequestFields(t, b)
	builtCSR, _ := parseRequestCSR(t, built)
	if got := fieldValue(t, built, "TQSL_CRQ_NAME"); got != "José Ñandú" {
		t.Errorf("TQSL_CRQ_NAME = %q", got)
	}
	for _, v := range fixtureVersions() {
		t.Run(v, func(t *testing.T) {
			gold := readRequestFields(t, readTestdata(t, "tq5/"+v+"/nonascii.tq5"))
			csr, _ := parseRequestCSR(t, gold)
			var atv struct {
				OID   asn1.ObjectIdentifier
				Value asn1.RawValue
			}
			cn := subjectEntry(t, csr.RawSubject, oidCommonName)
			if len(cn) < 3 {
				t.Fatal("fixture CSR subject has no commonName")
			}
			if _, err := asn1.Unmarshal(cn[2:], &atv); err != nil {
				t.Fatal(err)
			}
			if got := hex.EncodeToString(atv.Value.FullBytes); got != wantCN {
				t.Fatalf("fixture commonName %s, want %s", got, wantCN)
			}
			if got := fieldValue(t, gold, "TQSL_CRQ_NAME"); got != r.Name {
				t.Errorf("fixture TQSL_CRQ_NAME = %q", got)
			}
			if !bytes.Equal(builtCSR.RawSubject, csr.RawSubject) {
				t.Fatalf("subject %x, TrustedQSL %x", builtCSR.RawSubject, csr.RawSubject)
			}
		})
	}
}

// TestBuildRequestLongEmail: OpenSSL refuses an emailAddress over 128 bytes,
// and TrustedQSL ignores the failure (openssl_cert.cpp:675-677). It writes a
// request whose CSR has no email while TQSL_CRQ_EMAIL holds it, as the
// longemail fixture shows (checked in TestBuildRequestTrustedQSLGolden).
// BuildRequest returns an error for an email over 128 bytes.
func TestBuildRequestLongEmail(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, n := range []int{128, 129, 180} {
		r := sampleRequest()
		r.Email = "a@" + strings.Repeat("b", n-4) + ".c"
		b, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader)
		if n == 128 {
			if err != nil {
				t.Fatalf("128 bytes: %v", err)
			}
			csr, _ := parseRequestCSR(t, readRequestFields(t, b))
			if subjectEntry(t, csr.RawSubject, oidEmailAddress) == nil {
				t.Error("128-byte email missing from the CSR subject")
			}
			continue
		}
		if !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), "Email") {
			t.Errorf("%d bytes: %v", n, err)
		}
	}
}

// TestBuildRequestIdentLimit: TrustedQSL writes TQSL_IDENT through
// snprintf into char buf[200] (openssl_cert.cpp:508, 628-630), so the text
// holds 199 bytes. Its own text is built from version numbers and always fits;
// the caller's Program and Version can overrun it, which is an error here.
func TestBuildRequestIdentLimit(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	major, minor := cfg.Version()
	rest := fmt.Sprintf(": 1.2, Lib: V%s, Config: %d.%d", tqslLibVersion, major, minor)
	for _, tc := range []struct {
		size int
		ok   bool
	}{{199, true}, {200, false}} {
		id := Ident{Program: strings.Repeat("p", tc.size-len(rest)), Version: "1.2"}
		b, _, err := BuildRequest(cfg, sampleRequest(), id, rand.Reader)
		if !tc.ok {
			if !errors.Is(err, ErrInvalidRequest) || !errors.Is(err, ErrInvalidIdent) || !strings.Contains(err.Error(), "200 bytes") {
				t.Errorf("%d bytes: %v", tc.size, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%d bytes: %v", tc.size, err)
		}
		if got := fieldValue(t, readRequestFields(t, b), "TQSL_IDENT"); len(got) != tc.size {
			t.Errorf("TQSL_IDENT is %d bytes, want %d", len(got), tc.size)
		}
	}
}

// TestBuildRequestFieldLimits checks the sizes of TQSL_CERT_REQ's fields
// (tqsllib.h:48-54, 116-134). TrustedQSL's callers copy into fixed buffers;
// BuildRequest returns an error for a longer value, after trimming.
func TestBuildRequestFieldLimits(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, tc := range []struct {
		field string
		limit int
		set   func(*Request, string)
		fill  string
	}{
		{"Callsign", 20, func(r *Request, v string) { r.Callsign = v }, "K1" + strings.Repeat("A", 18)},
		{"Name", 60, func(r *Request, v string) { r.Name = v }, strings.Repeat("n", 60)},
		{"Address1", 80, func(r *Request, v string) { r.Address1 = v }, strings.Repeat("a", 80)},
		{"Address2", 80, func(r *Request, v string) { r.Address2 = v }, strings.Repeat("a", 80)},
		{"City", 80, func(r *Request, v string) { r.City = v }, strings.Repeat("c", 80)},
		{"State", 80, func(r *Request, v string) { r.State = v }, strings.Repeat("s", 80)},
		{"Postal", 20, func(r *Request, v string) { r.Postal = v }, strings.Repeat("9", 20)},
		{"Country", 80, func(r *Request, v string) { r.Country = v }, strings.Repeat("u", 80)},
	} {
		t.Run(tc.field, func(t *testing.T) {
			r := sampleRequest()
			tc.set(&r, "  "+tc.fill+"  ")
			if _, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader); err != nil {
				t.Fatalf("%d bytes plus white space: %v", tc.limit, err)
			}
			tc.set(&r, tc.fill+"A")
			_, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader)
			if !errors.Is(err, ErrInvalidRequest) || !strings.Contains(err.Error(), tc.field) {
				t.Fatalf("%d bytes: %v", tc.limit+1, err)
			}
		})
	}
	t.Run("counts bytes", func(t *testing.T) {
		r := sampleRequest()
		r.City = strings.Repeat("é", 41)
		if _, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("82 bytes in 41 characters: %v", err)
		}
		r.City = strings.Repeat("é", 40)
		if _, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader); err != nil {
			t.Fatalf("80 bytes in 40 characters: %v", err)
		}
	})
}

func sampleRequest() Request {
	return Request{Callsign: "KF0TST", Name: "John Q Public", Email: "john@example.org", Address1: "1 Main Street", City: "Doña Ana", State: "NM", Postal: "88001", Country: "USA", DXCC: 291, QSONotBefore: Date{2020, 5, 14}, QSONotAfter: Date{2029, 3, 19}}
}

func buildTestRequest(t testing.TB, cfg *Config, req Request) ([]requestField, *rsa.PrivateKey) {
	t.Helper()
	b, k, err := BuildRequest(cfg, req, Ident{Program: "Logger", Version: "1.2"}, rand.Reader)
	if err != nil {
		t.Fatalf("BuildRequest: %v", err)
	}
	return readRequestFields(t, b), k
}

func fieldValue(t testing.TB, fields []requestField, name string) string {
	t.Helper()
	for _, f := range fields {
		if f.name == name {
			return f.value
		}
	}
	t.Fatalf("missing field %s", name)
	return ""
}

func TestBuildRequestLayoutNew(t *testing.T) {
	f, _ := buildTestRequest(t, loadTestConfig(t, "config-11.35.xml"), sampleRequest())
	// openssl_cert.cpp:627-656 and :700-717; REQUEST is checked separately.
	want := []requestField{{"TQSL_IDENT", "Logger: 1.2, Lib: V2.8.8, Config: 11.35"}, {"TQSL_CRQ_NEW", ""}, {"TQSL_CRQ_PROVIDER", "American Radio Relay League"}, {"TQSL_CRQ_PROVIDER_UNIT", "Logbook of the World"}, {"TQSL_CRQ_EMAIL", "john@example.org"}, {"TQSL_CRQ_NAME", "John Q Public"}, {"TQSL_CRQ_ADDRESS1", "1 Main Street"}, {"TQSL_CRQ_ADDRESS2", ""}, {"TQSL_CRQ_CITY", "Doña Ana"}, {"TQSL_CRQ_STATE", "NM"}, {"TQSL_CRQ_POSTAL", "88001"}, {"TQSL_CRQ_COUNTRY", "USA"}, {"TQSL_CRQ_DXCC_ENTITY", "291"}, {"TQSL_CRQ_QSO_NOT_BEFORE", "2020-05-14"}, {"TQSL_CRQ_QSO_NOT_AFTER", "2029-03-19"}, {"TQSL_CRQ_REQUEST", fieldValue(t, f, "TQSL_CRQ_REQUEST")}, {"eor", ""}}
	if !reflect.DeepEqual(f, want) {
		t.Fatalf("fields:\n%#v\nwant:\n%#v", f, want)
	}
}

func TestBuildRequestOpenEnded(t *testing.T) {
	r := sampleRequest()
	r.QSONotAfter = Date{}
	f, _ := buildTestRequest(t, loadTestConfig(t, "config-11.35.xml"), r)
	for _, v := range f {
		if v.name == "TQSL_CRQ_QSO_NOT_AFTER" {
			t.Fatal("unexpected end date")
		}
	}
	if len(f) != 16 {
		t.Fatalf("got %d fields", len(f))
	}
}

func TestBuildRequestIdent(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	defVer := defaultModuleVersion()
	for _, tt := range []struct {
		id   Ident
		want string
	}{
		{Ident{Program: "Logger", Version: "1.2"}, "Logger: 1.2, Lib: V" + tqslLibVersion + ", Config: 11.35"},
		{Ident{Program: "Logger", Version: "v1.2"}, "Logger: 1.2, Lib: V" + tqslLibVersion + ", Config: 11.35"},
		{Ident{Program: "Logger", Version: "V1.2"}, "Logger: 1.2, Lib: V" + tqslLibVersion + ", Config: 11.35"},
		{Ident{}, "go-gabbi: " + defVer + ", Lib: V" + tqslLibVersion + ", Config: 11.35"},
	} {
		b, _, err := BuildRequest(cfg, sampleRequest(), tt.id, rand.Reader)
		if err != nil {
			t.Fatalf("BuildRequest(%+v): %v", tt.id, err)
		}
		if got := fieldValue(t, readRequestFields(t, b), "TQSL_IDENT"); got != tt.want {
			t.Errorf("Ident %+v: TQSL_IDENT = %q, want %q", tt.id, got, tt.want)
		}
	}
}

func parseRequestCSR(t testing.TB, f []requestField) (*x509.CertificateRequest, []byte) {
	t.Helper()
	p, rest := pem.Decode([]byte(fieldValue(t, f, "TQSL_CRQ_REQUEST")))
	if p == nil || p.Type != "CERTIFICATE REQUEST" || len(rest) != 0 {
		t.Fatal("bad CSR PEM")
	}
	c, err := x509.ParseCertificateRequest(p.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c, p.Bytes
}

func TestBuildRequestCSR(t *testing.T) {
	f, key := buildTestRequest(t, loadTestConfig(t, "config-11.35.xml"), sampleRequest())
	c, _ := parseRequestCSR(t, f)
	if err := c.CheckSignature(); err != nil {
		t.Fatal(err)
	}
	if c.Version != 0 || c.SignatureAlgorithm != x509.SHA256WithRSA || len(c.Extensions) != 0 {
		t.Fatalf("bad CSR: %#v", c)
	}
	var info struct {
		Version    int
		Subject    asn1.RawValue
		PublicKey  asn1.RawValue
		Attributes asn1.RawValue
	}
	if rest, err := asn1.Unmarshal(c.RawTBSCertificateRequest, &info); err != nil || len(rest) != 0 || info.Attributes.Class != asn1.ClassContextSpecific || info.Attributes.Tag != 0 || len(info.Attributes.Bytes) != 0 {
		t.Fatalf("CSR attributes: %#v, %v", info.Attributes, err)
	}
	if key.N.BitLen() != 1024 || key.E != 65537 || !key.Public().(*rsa.PublicKey).Equal(c.PublicKey) {
		t.Fatal("bad CSR public key")
	}
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(c.RawSubject, &seq); err != nil || len(rest) != 0 {
		t.Fatal("bad subject")
	}
	data := seq.Bytes
	for i, expected := range []struct {
		oid   string
		tag   int
		value string
	}{{"1.3.6.1.4.1.12348.1.1", 12, "KF0TST"}, {"2.5.4.3", 12, "John Q Public"}, {"1.2.840.113549.1.9.1", 22, "john@example.org"}} {
		var set asn1.RawValue
		var err error
		data, err = asn1.Unmarshal(data, &set)
		if err != nil || set.Tag != asn1.TagSet {
			t.Fatalf("RDN %d: %v", i, err)
		}
		var atv struct {
			OID   asn1.ObjectIdentifier
			Value asn1.RawValue
		}
		if rest, err := asn1.Unmarshal(set.Bytes, &atv); err != nil || len(rest) != 0 || atv.OID.String() != expected.oid || atv.Value.Tag != expected.tag || string(atv.Value.Bytes) != expected.value {
			t.Fatalf("RDN %d: %#v %v", i, atv, err)
		}
	}
	if len(data) != 0 {
		t.Fatal("extra subject RDN")
	}
}

// externalSigner models a caller-owned KMS/HSM implementation.
type externalSigner struct{ key *rsa.PrivateKey }

func (s *externalSigner) Public() crypto.PublicKey { return &s.key.PublicKey }
func (s *externalSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(r, digest, opts)
}

type changingSigner struct {
	key   *rsa.PrivateKey
	calls int
}

type badPublicSigner struct{ pub *rsa.PublicKey }

func (s *badPublicSigner) Public() crypto.PublicKey { return s.pub }
func (s *badPublicSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("not called")
}

func (s *changingSigner) Public() crypto.PublicKey {
	s.calls++
	if s.calls > 1 {
		return nil
	}
	return &s.key.PublicKey
}
func (s *changingSigner) Sign(r io.Reader, d []byte, o crypto.SignerOpts) ([]byte, error) {
	return s.key.Sign(r, d, o)
}

func TestBuildRequestMalformedSigner(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	c := requestCredential(t)
	r := sampleRequest()
	r.Kind = Additional
	r.Signer = &c
	t.Run("changing public key", func(t *testing.T) {
		c := c
		c.Signer = &changingSigner{key: c.Signer.(*externalSigner).key}
		r := r
		r.Signer = &c
		if _, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader); err != nil {
			t.Fatalf("sign using verified public key: %v", err)
		}
	})
	t.Run("malformed private key", func(t *testing.T) {
		c := c
		c.Signer = &rsa.PrivateKey{}
		r := r
		r.Signer = &c
		if _, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("invalid RSA public key", func(t *testing.T) {
		c := c
		cert := *c.Cert
		x := *cert.X509
		pub := &rsa.PublicKey{N: big.NewInt(0), E: 0}
		x.PublicKey = pub
		cert.X509 = &x
		c.Cert = &cert
		c.Signer = &badPublicSigner{pub: pub}
		r := r
		r.Signer = &c
		if _, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("nil certificate public key", func(t *testing.T) {
		c := c
		cert := *c.Cert
		x := *cert.X509
		var nilKey *rsa.PublicKey
		x.PublicKey = nilKey
		cert.X509 = &x
		c.Cert = &cert
		r := r
		r.Signer = &c
		if _, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader); !errors.Is(err, ErrInvalidRequest) {
			t.Fatalf("got %v", err)
		}
	})
}

func TestBuildRequestRejectsMalformedIssuer(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	cred := requestCredential(t)
	for _, issuer := range [][]byte{{0xff}, {0x30, 0x00}, {0x30, 0x00, 0x00}} {
		c := cred
		cert := *c.Cert
		x := *cert.X509
		x.RawIssuer = issuer
		cert.X509 = &x
		c.Cert = &cert
		r := sampleRequest()
		r.Kind, r.Signer = Additional, &c
		if _, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader); !errors.Is(err, ErrInvalidRequest) {
			t.Errorf("issuer %x: got %v", issuer, err)
		}
	}
}

func requestCredential(t testing.TB) Credential {
	t.Helper()
	k := newTestKey(t)
	issuer, err := asn1.Marshal(pkix.RDNSequence{{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "Test CA"}}, {{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: "ca@example.org"}}})
	if err != nil {
		t.Fatal(err)
	}
	return Credential{Cert: &Certificate{Callsign: "KF0TST", X509: &x509.Certificate{PublicKey: &k.PublicKey, RawIssuer: issuer, SerialNumber: big.NewInt(12345), NotAfter: time.Now().Add(24 * time.Hour)}}, Signer: &externalSigner{k}}
}

func TestBuildRequestSigned(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	cred := requestCredential(t)
	for _, tc := range []struct {
		kind   RequestKind
		marker string
	}{{Renewal, "TQSL_CRQ_RENEWAL"}, {Additional, "TQSL_CRQ_ADDITIONAL"}} {
		t.Run(tc.marker, func(t *testing.T) {
			r := sampleRequest()
			r.Kind = tc.kind
			r.Signer = &cred
			f, _ := buildTestRequest(t, cfg, r)
			if f[1].name != tc.marker {
				t.Fatal(f[1])
			}
			_, der := parseRequestCSR(t, f)
			encoded := fieldValue(t, f, "TQSL_CRQ_SIGNATURE")
			if len(encoded) != 175 || len(strings.Split(encoded, "\n")[0]) != 64 || len(strings.Split(encoded, "\n")[1]) != 64 || !strings.HasSuffix(encoded, "\n") {
				t.Fatalf("signature format %q", encoded)
			}
			sig, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				t.Fatal(err)
			}
			h := sha1.Sum(der)
			if err := rsa.VerifyPKCS1v15(cred.Signer.Public().(*rsa.PublicKey), crypto.SHA1, h[:], sig); err != nil {
				t.Fatal(err)
			}
			if got := fieldValue(t, f, "TQSL_CRQ_SIGNATURE_CERT_ISSUER"); got != "/CN=Test CA/emailAddress=ca@example.org" {
				t.Fatal(got)
			}
			if got := fieldValue(t, f, "TQSL_CRQ_SIGNATURE_CERT_SERIAL"); got != "12345" {
				t.Fatal(got)
			}
		})
	}
}

func TestBuildRequestTrim(t *testing.T) {
	r := sampleRequest()
	r.Name = "  John   Q  Public "
	r.Callsign = " kf0tst "
	f, _ := buildTestRequest(t, loadTestConfig(t, "config-11.35.xml"), r)
	if fieldValue(t, f, "TQSL_CRQ_NAME") != "John Q Public" {
		t.Fatal("bad trim")
	}
	c, _ := parseRequestCSR(t, f)
	if c.Subject.Names[0].Value != "KF0TST" {
		t.Fatal(c.Subject.Names)
	}
}

func TestBuildRequestByteLengths(t *testing.T) {
	b, _, err := BuildRequest(loadTestConfig(t, "config-11.35.xml"), sampleRequest(), Ident{}, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte("<TQSL_CRQ_CITY:9>Doña Ana\n\n")) {
		t.Fatal("length is not bytes")
	}
}

func TestBuildRequestValidation(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	cred := requestCredential(t)
	tests := []struct {
		name, label string
		edit        func(*Request)
	}{
		{"name", "Name", func(r *Request) { r.Name = "" }}, {"call", "Call Sign", func(r *Request) { r.Callsign = "" }}, {"address", "Address", func(r *Request) { r.Address1 = "" }}, {"city", "City", func(r *Request) { r.City = "" }}, {"country", "Country", func(r *Request) { r.Country = "" }}, {"email", "Email address", func(r *Request) { r.Email = "" }},
		{"email short", "", func(r *Request) { r.Email = "a@b" }}, {"email local", "", func(r *Request) { r.Email = "@b.c" }}, {"email domain", "", func(r *Request) { r.Email = "ab.c@" }}, {"bad call", "", func(r *Request) { r.Callsign = "0BAD" }}, {"long call", "", func(r *Request) { r.Callsign = "K12345678901234567890" }}, {"dxcc", "", func(r *Request) { r.DXCC = -1 }}, {"date order", "", func(r *Request) { r.QSONotAfter = Date{2019, 1, 1} }}, {"bad date", "", func(r *Request) { r.QSONotBefore = Date{2020, 2, 30} }}, {"renewal signer", "", func(r *Request) { r.Kind = Renewal }}, {"additional signer", "", func(r *Request) { r.Kind = Additional }}, {"wrong call", "", func(r *Request) { r.Kind = Renewal; r.Signer = &cred; r.Callsign = "W1AW" }}, {"kind", "", func(r *Request) { r.Kind = 99 }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := sampleRequest()
			tc.edit(&r)
			_, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader)
			if !errors.Is(err, ErrInvalidRequest) || tc.label != "" && err.Error() != "gabbi: invalid certificate request: Missing parameter: "+tc.label {
				t.Fatalf("got %v", err)
			}
		})
	}
	if _, _, err := BuildRequest(nil, sampleRequest(), Ident{}, rand.Reader); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil config: %v", err)
	}
	if _, _, err := BuildRequest(cfg, sampleRequest(), Ident{}, nil); !errors.Is(err, ErrInvalidRequest) {
		t.Fatalf("nil random: %v", err)
	}
}

// renewalCredential returns requestCredential with the certificate expiring
// at notAfter.
func renewalCredential(t testing.TB, notAfter time.Time) Credential {
	t.Helper()
	c := requestCredential(t)
	cert := *c.Cert
	x := *cert.X509
	x.NotAfter = notAfter
	cert.X509 = &x
	c.Cert = &cert
	return c
}

// TestBuildRequestDoesNotCheckRenewalWindow: tqsl_createCertRequest has no
// renewal check (openssl_cert.cpp:497-740). TrustedQSL's application makes it
// with tqsl_isCertificateRenewable (apps/tqsl.cpp:7501-7514), which is
// Certificate.Renewable here, so BuildRequest builds a renewal for a
// certificate that expired long ago.
func TestBuildRequestDoesNotCheckRenewalWindow(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, notAfter := range []time.Time{
		time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2000, 6, 30, 23, 59, 59, 0, time.UTC),
	} {
		cred := renewalCredential(t, notAfter)
		r := sampleRequest()
		r.Kind, r.Signer = Renewal, &cred
		if _, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader); err != nil {
			t.Errorf("certificate expired %s: %v", notAfter.Format(time.DateOnly), err)
		}
	}
}

// TestBuildRequestSignedSerial: TrustedQSL prints ASN1_INTEGER_get as %ld
// and ignores its error value (openssl_cert.cpp:711), so a serial above the
// largest C long is written as -1. BuildRequest writes the full decimal
// serial.
func TestBuildRequestSignedSerial(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, serial := range []string{"1", "9223372036854775807", "9223372036854775808", "1180591620717411303424"} {
		cred := requestCredential(t)
		x := *cred.Cert.X509
		x.SerialNumber, _ = new(big.Int).SetString(serial, 10)
		cert := *cred.Cert
		cert.X509 = &x
		cred.Cert = &cert
		r := sampleRequest()
		r.Kind, r.Signer = Additional, &cred
		f, _ := buildTestRequest(t, cfg, r)
		if got := fieldValue(t, f, "TQSL_CRQ_SIGNATURE_CERT_SERIAL"); got != serial {
			t.Errorf("serial %s written as %q", serial, got)
		}
	}
}

func certExpiring(notAfter time.Time) *Certificate {
	return &Certificate{X509: &x509.Certificate{NotAfter: notAfter}}
}

// TestCertificateRenewable checks the date rule of tqsl_isCertificateRenewable
// (openssl_cert.cpp:932-936, 977-982) with fixed clocks. The day counts in
// the rows that cross a leap day and a year boundary are in
// testdata/subtractdates/tqsl-2.8.8.txt.
func TestCertificateRenewable(t *testing.T) {
	utc := func(y int, m time.Month, d, h, min int) time.Time { return time.Date(y, m, d, h, min, 0, 0, time.UTC) }
	expiry := utc(2023, 11, 20, 23, 59)
	for _, tc := range []struct {
		name   string
		cert   *Certificate
		now    time.Time
		window int
		want   bool
	}{
		{"expires later today", certExpiring(expiry), utc(2023, 11, 20, 0, 0), 180, true},
		{"expires tomorrow", certExpiring(expiry), utc(2023, 11, 19, 12, 0), 180, true},
		{"expired yesterday", certExpiring(expiry), utc(2023, 11, 21, 0, 0), 180, true},
		// 2023-11-20 to 2024-05-17 is 179 days and to 05-18 is 180, across a
		// year boundary and the leap day 2024-02-29.
		{"179 days after, leap day and new year between", certExpiring(expiry), utc(2024, 5, 17, 23, 59), 180, true},
		{"180 days after", certExpiring(expiry), utc(2024, 5, 18, 0, 0), 180, false},
		{"181 days after", certExpiring(expiry), utc(2024, 5, 19, 0, 0), 180, false},
		// 2024-09-01 to 2025-02-27 is 179 days and to 02-28 is 180, across a
		// year boundary.
		{"179 days after, new year between", certExpiring(utc(2024, 9, 1, 0, 0)), utc(2025, 2, 27, 23, 59), 180, true},
		{"180 days after, new year between", certExpiring(utc(2024, 9, 1, 0, 0)), utc(2025, 2, 28, 0, 0), 180, false},
		{"window 30, day 29", certExpiring(expiry), utc(2023, 12, 19, 0, 0), 30, true},
		{"window 30, day 30", certExpiring(expiry), utc(2023, 12, 20, 0, 0), 30, false},
		{"window 0, expired yesterday", certExpiring(expiry), utc(2023, 11, 21, 0, 0), 0, false},
		{"window 0, expires today", certExpiring(expiry), utc(2023, 11, 20, 12, 0), 0, true},
		{"window -5, expired yesterday", certExpiring(expiry), utc(2023, 11, 21, 0, 0), -5, false},
		{"window -5, not expired", certExpiring(expiry), utc(2023, 11, 1, 0, 0), -5, true},
		// The date is the UTC date of now: 2024-05-17 20:00 at UTC-5 is
		// 2024-05-18 01:00 UTC.
		{"UTC date of a local clock", certExpiring(expiry), time.Date(2024, 5, 17, 20, 0, 0, 0, time.FixedZone("UTC-5", -5*3600)), 180, false},
		// 2023-11-21 03:00 at UTC+5 is 2023-11-20 22:00 UTC. The UTC date
		// gives 180 days on 2024-05-18, the local date 179.
		{"expiry held in another zone", certExpiring(time.Date(2023, 11, 21, 3, 0, 0, 0, time.FixedZone("UTC+5", 5*3600))), utc(2024, 5, 18, 0, 0), 180, false},
		{"nil certificate", nil, utc(2023, 11, 1, 0, 0), 180, false},
		{"no X509", &Certificate{}, utc(2023, 11, 1, 0, 0), 180, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cert.Renewable(tc.now, tc.window); got != tc.want {
				t.Errorf("Renewable(%s, %d) = %v, want %v", tc.now.Format(time.RFC3339), tc.window, got, tc.want)
			}
		})
	}
	if DefaultRenewalWindow != 180 {
		t.Errorf("DefaultRenewalWindow = %d", DefaultRenewalWindow)
	}
}

// TestSubtractDatesMatchesTrustedQSL compares subtractDates with
// testdata/subtractdates/subtractdates.c, which runs tqsl_subtractDates on
// each pair of dates, and checks that Renewable agrees with the day count for
// every pair: a certificate expiring on the first date is renewable on the
// second when the count is below the window.
func TestSubtractDatesMatchesTrustedQSL(t *testing.T) {
	n := 0
	for i, line := range strings.Split(string(readTestdata(t, "subtractdates/tqsl-2.8.8.txt")), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != 3 {
			t.Fatalf("testdata/subtractdates/tqsl-2.8.8.txt:%d: malformed line %q", i+1, line)
		}
		a, errA := ParseDate(f[0])
		b, errB := ParseDate(f[1])
		want, errW := strconv.Atoi(f[2])
		if errA != nil || errB != nil || errW != nil {
			t.Fatalf("testdata/subtractdates/tqsl-2.8.8.txt:%d: malformed line %q", i+1, line)
		}
		n++
		if got := subtractDates(a, b); got != want {
			t.Errorf("subtractDates(%s, %s) = %d; TrustedQSL gives %d", a, b, got, want)
		}
		expiry := time.Date(a.Year, a.Month, a.Day, 23, 59, 59, 0, time.UTC)
		now := time.Date(b.Year, b.Month, b.Day, 0, 0, 0, 0, time.UTC)
		for _, window := range []int{DefaultRenewalWindow, 30} {
			if got := certExpiring(expiry).Renewable(now, window); got != (want < window) {
				t.Errorf("Renewable expiring %s at %s, window %d = %v, day count %d", a, b, window, got, want)
			}
		}
	}
	if n < 300 {
		t.Fatalf("read %d pairs, want at least 300", n)
	}
}

// crqwiz.cpp:1477-1485,1539-1572,1841-1849; location.cpp:919-936.
func TestBuildRequestDXCCValidity(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	cred := requestCredential(t)
	tests := []struct {
		name       string
		dxcc       int
		start, end Date
		kind       RequestKind
		wantError  bool
		wantEnd    string
	}{
		{"none unsigned", 0, Date{2020, 1, 1}, Date{}, NewRequest, true, ""},
		{"none signed", 0, Date{2020, 1, 1}, Date{}, Additional, false, ""},
		{"before start", 8, Date{1945, 11, 14}, Date{1976, 6, 29}, NewRequest, true, ""},
		{"inclusive boundaries", 8, Date{1945, 11, 15}, Date{1976, 6, 29}, NewRequest, false, "1976-06-29"},
		{"after end", 8, Date{1976, 6, 30}, Date{}, NewRequest, true, ""},
		{"end after range", 8, Date{1976, 6, 1}, Date{1976, 6, 30}, NewRequest, true, ""},
		{"deleted open end", 8, Date{1976, 6, 1}, Date{}, NewRequest, false, "1976-06-29"},
		{"current open end", 291, Date{2020, 1, 1}, Date{}, NewRequest, false, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := sampleRequest()
			r.DXCC, r.QSONotBefore, r.QSONotAfter, r.Kind = tc.dxcc, tc.start, tc.end, tc.kind
			if tc.kind != NewRequest {
				r.Signer = &cred
			}
			b, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader)
			if tc.wantError {
				if !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			f := readRequestFields(t, b)
			got := ""
			for _, v := range f {
				if v.name == "TQSL_CRQ_QSO_NOT_AFTER" {
					got = v.value
				}
			}
			if got != tc.wantEnd {
				t.Fatalf("end %q, want %q", got, tc.wantEnd)
			}
		})
	}
}

func TestConfigProvider(t *testing.T) {
	for _, file := range []string{"config-11.34.tq6", "config-11.35.xml"} {
		t.Run(file, func(t *testing.T) {
			name, unit := loadTestConfig(t, file).Provider()
			if name != "American Radio Relay League" || unit != "Logbook of the World" {
				t.Fatalf("%q %q", name, unit)
			}
		})
	}
	var cfg *Config
	name, unit := cfg.Provider()
	if name != "" || unit != "" {
		t.Fatal(name, unit)
	}
}

func TestBuildRequestNoProviders(t *testing.T) {
	data := readTestdata(t, "config-11.35.xml")
	start := bytes.Index(data, []byte("<providers>"))
	end := bytes.Index(data, []byte("</providers>"))
	if start < 0 || end < 0 {
		t.Fatal("missing providers")
	}
	data = append(bytes.Clone(data[:start]), data[end+len("</providers>"):]...)
	cfg, err := ParseConfig(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	f, _ := buildTestRequest(t, cfg, sampleRequest())
	if fieldValue(t, f, "TQSL_CRQ_PROVIDER") != "" || fieldValue(t, f, "TQSL_CRQ_PROVIDER_UNIT") != "" {
		t.Fatal("providers not empty")
	}
}

// FuzzBuildRequest checks that every refusal wraps ErrInvalidRequest and that
// every request re-parses, with a CSR that parses too. The fields in order are
// callsign, name, email, address 1 and 2, city, state, postal code, country.
func FuzzBuildRequest(f *testing.F) {
	valid := []string{"KF0TST", "John Q Public", "john@example.org", "1 Main Street", "Apt 2", "Doña Ana", "NM", "88001", "USA"}
	limits := []int{20, 60, 128, 80, 80, 80, 80, 20, 80}
	for i, v := range valid {
		f.Add(byte(i), v)
		f.Add(byte(i), strings.Repeat("a", limits[i]))
		f.Add(byte(i), strings.Repeat("a", limits[i]+1))
	}
	f.Add(byte(1), "José Ñandú")
	f.Add(byte(2), "é@b.c")
	f.Add(byte(2), "a@"+strings.Repeat("b", 124)+".c")
	f.Add(byte(1), "\x00")
	f.Add(byte(5), "\xe9")
	f.Add(byte(3), " \t a \n\n<eor> ")
	cfg := loadTestConfig(f, "config-11.35.xml")
	f.Fuzz(func(t *testing.T, which byte, value string) {
		r := sampleRequest()
		// Keep the other fields valid so mutations can reach CSR generation.
		fields := []*string{&r.Callsign, &r.Name, &r.Email, &r.Address1, &r.Address2, &r.City, &r.State, &r.Postal, &r.Country}
		*fields[int(which)%len(fields)] = value
		b, _, err := BuildRequest(cfg, r, Ident{}, rand.Reader)
		if err != nil {
			if !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("error does not wrap ErrInvalidRequest: %v", err)
			}
			return
		}
		parseRequestCSR(t, readRequestFields(t, b))
	})
}
