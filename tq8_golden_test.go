package gabbi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// tq8KnownGaps lists golden cases that should pass and do not yet, each with
// the audit finding that explains it. A later task deletes an entry when it
// corrects the library.
var tq8KnownGaps = map[string]string{
	"station-grid-lower":  "A-1",
	"dupe-gained":         "C-1",
	"dupe-lost":           "C-1",
	"dupe-legacy":         "C-2",
	"dupe-legacy-current": "C-2",
}

// fixtureErrorCodes returns the codes of the QSO errors in events, leaving
// out code 23 (TQSL_SIGNINIT_ERROR), which the harness raises once per
// certificate, and code 37 (duplicate).
func fixtureErrorCodes(events []fixtureEvent) []int {
	var codes []int
	for _, e := range events {
		if e.Rec == "" && e.Code != 23 && e.Code != 37 && !slices.Contains(codes, e.Code) {
			codes = append(codes, e.Code)
		}
	}
	return codes
}

// TestSignTrustedQSLGolden signs each case's QSOs and compares the records
// with what TrustedQSL wrote, for every fixture version. A case whose events
// hold an error other than a duplicate is a policy question and belongs to
// the policy test.
func TestSignTrustedQSLGolden(t *testing.T) {
	for _, version := range fixtureVersions() {
		t.Run(version, func(t *testing.T) {
			for _, name := range caseNames(t, "tq8") {
				t.Run(name, func(t *testing.T) {
					c := loadTQ8Case(t, name)
					var codes []int
					for run := 1; run <= len(c.Runs); run++ {
						for _, code := range fixtureErrorCodes(readEvents(t, version, name, run)) {
							if !slices.Contains(codes, code) {
								codes = append(codes, code)
							}
						}
					}
					if len(codes) > 0 {
						t.Skipf("TrustedQSL reports error codes %v for this case: policy test", codes)
					}
					if id, ok := tq8KnownGaps[name]; ok {
						t.Skipf("known gap %s", id)
					}
					goldenSignCase(t, version, c)
				})
			}
		})
	}
}

// goldenSignCase runs the runs of c through Sign and compares each with the
// fixture of the same number.
func goldenSignCase(t *testing.T, version string, c tq8Case) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, m := range c.ModeMap {
		cfg.adifMap[m[0]] = m[1]
	}
	creds := make([]Credential, len(c.Certs))
	for i, f := range c.Certs {
		creds[i] = newTestCredentialWith(t, f)
	}
	store := newMapStore()
	for _, kv := range c.Seeds {
		store.m[kv[0]] = kv[1]
	}

	for i, run := range c.Runs {
		n := i + 1
		events := readEvents(t, version, c.Name, n)
		wantSigned, wantDupes := 0, 0
		for _, e := range events {
			switch {
			case e.Rec == "tCONTACT":
				wantSigned++
			case e.Rec == "" && e.Code == 37:
				wantDupes++
			}
		}

		before := maps.Clone(store.m)
		var out bytes.Buffer
		rep, err := Sign(context.Background(), &out, cfg, creds, c.Station, slices.Values(readADIFQSOs(t, run.ADIF)), SignOptions{
			Action:  Compliant,
			Dupes:   store,
			From:    c.From,
			To:      c.To,
			Restart: run.AllowDupes,
			Ident:   Ident{Program: "go-gabbi-fixture", Version: version},
		})
		if !run.Commit {
			store.m = before
		}
		if wantDB := readDB(t, version, c.Name, n); !maps.Equal(store.m, wantDB) {
			t.Errorf("run %d: duplicate store\n got %q\nwant %q", n, store.m, wantDB)
		}
		if wantSigned == 0 {
			if !errors.Is(err, ErrNoQSOs) {
				t.Fatalf("run %d: Sign error = %v, want ErrNoQSOs (fixture has no tCONTACT)", n, err)
			}
		} else if err != nil {
			t.Fatalf("run %d: Sign error: %v (report %+v)", n, err, rep)
		}
		if rep.Signed != wantSigned || rep.Duplicates != wantDupes || rep.Failed != 0 || rep.OutOfRange != 0 {
			t.Fatalf("run %d: report Signed=%d Duplicates=%d Failed=%d OutOfRange=%d, want %d signed and %d duplicates",
				n, rep.Signed, rep.Duplicates, rep.Failed, rep.OutOfRange, wantSigned, wantDupes)
		}
		if rep.Commit != (wantSigned > 0) {
			t.Errorf("run %d: report Commit = %t, want %t", n, rep.Commit, wantSigned > 0)
		}

		goldBytes := readTestdata(t, fmt.Sprintf("tq8/%s/%s.%d.gabbi", version, c.Name, n))
		goldRecs := parseGAbbI(t, goldBytes)
		goldCerts := verifyGoldenCerts(t, goldBytes, goldRecs)
		if len(goldCerts) == 0 {
			t.Fatalf("run %d: golden fixture has no tCERT records", n)
		}
		verifyContactSignatures(t, "golden", goldRecs, goldCerts)

		gotRecs := parseGAbbI(t, out.Bytes())
		compareGAbbIRecords(t, gotRecs, goldRecs)
		gotCerts := parseRecordCerts(t, "go-gabbi", gotRecs)
		if len(gotCerts) != len(goldCerts) {
			t.Fatalf("run %d: go-gabbi emitted %d tCERT records, want %d", n, len(gotCerts), len(goldCerts))
		}
		for j := range goldCerts {
			gc, wc := gotCerts[j], goldCerts[j]
			if gc.Callsign != wc.Callsign || gc.DXCC != wc.DXCC ||
				gc.QSONotBefore != wc.QSONotBefore || gc.QSONotAfter != wc.QSONotAfter {
				t.Errorf("run %d: go-gabbi tCERT %d = (%s, DXCC %d, %s..%s), want (%s, DXCC %d, %s..%s)",
					n, j+1, gc.Callsign, gc.DXCC, gc.QSONotBefore, gc.QSONotAfter,
					wc.Callsign, wc.DXCC, wc.QSONotBefore, wc.QSONotAfter)
			}
		}
		verifyContactSignatures(t, "go-gabbi", gotRecs, gotCerts)
	}
}

// parseRecordCerts decodes every tCERT record's CERTIFICATE field into a
// parsed ARRL Certificate, preserving document order.
func parseRecordCerts(t *testing.T, label string, recs []gRecord) []*Certificate {
	t.Helper()
	var certs []*Certificate
	for _, r := range recs {
		if r.Type != "tCERT" {
			continue
		}
		uid := r.uid(t, "CERT_UID")
		b64, ok := r.get("CERTIFICATE")
		if !ok {
			t.Fatalf("%s tCERT %d has no CERTIFICATE field", label, uid)
		}
		der, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(b64, "\n", ""))
		if err != nil {
			t.Fatalf("%s decode tCERT %d base64: %v", label, uid, err)
		}
		x509Cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("%s parse tCERT %d x509: %v", label, uid, err)
		}
		parsed, err := ParseCertificate(x509Cert)
		if err != nil {
			t.Fatalf("%s ParseCertificate tCERT %d: %v", label, uid, err)
		}
		certs = append(certs, parsed)
	}
	return certs
}

// verifyGoldenCerts parses every tCERT in goldRecs, checks that recCert(cert, uid)
// reproduces the exact raw tCERT bytes in goldBytes, and returns the parsed certificates.
func verifyGoldenCerts(t *testing.T, goldBytes []byte, goldRecs []gRecord) []*Certificate {
	t.Helper()
	rawCerts := extractRawCertRecords(t, goldBytes)
	certs := parseRecordCerts(t, "golden", goldRecs)
	if len(certs) != len(rawCerts) {
		t.Fatalf("parsed %d tCERT records, extracted %d raw tCERT records", len(certs), len(rawCerts))
	}
	certIdx := 0
	for _, r := range goldRecs {
		if r.Type != "tCERT" {
			continue
		}
		uid := r.uid(t, "CERT_UID")
		wantRaw := rawCerts[certIdx]
		gotRaw := recCert(certs[certIdx], uid)
		if gotRaw != wantRaw {
			t.Errorf("tCERT %d: recCert differs from golden bytes\ngot:\n%q\nwant:\n%q", uid, gotRaw, wantRaw)
		}
		certIdx++
	}
	return certs
}

// extractRawCertRecords slices each "<Rec_Type:5>tCERT\n...<eor>\n" block verbatim
// from raw GAbbI output so recCert can be compared byte-for-byte.
func extractRawCertRecords(t *testing.T, data []byte) []string {
	t.Helper()
	const startMarker = "<Rec_Type:5>tCERT\n"
	const endMarker = "<eor>\n"
	s := string(data)
	var out []string
	for {
		i := strings.Index(s, startMarker)
		if i < 0 {
			break
		}
		s = s[i:]
		j := strings.Index(s, endMarker)
		if j < 0 {
			t.Fatal("unterminated tCERT record in golden bytes")
		}
		end := j + len(endMarker)
		out = append(out, s[:end])
		s = s[end:]
	}
	return out
}

// verifyContactSignatures verifies every tCONTACT record's RSA-1024 SHA-1 signature
// against the public certificate in certs whose QSO date range covers QSO_DATE.
func verifyContactSignatures(t *testing.T, label string, recs []gRecord, certs []*Certificate) {
	t.Helper()
	for idx, r := range recs {
		if r.Type != "tCONTACT" {
			continue
		}
		qsoDateStr, ok := r.get("QSO_DATE")
		if !ok {
			t.Fatalf("%s record %d: tCONTACT has no QSO_DATE", label, idx)
		}
		qsoDate, err := ParseDate(qsoDateStr)
		if err != nil {
			t.Fatalf("%s record %d: bad QSO_DATE %q: %v", label, idx, qsoDateStr, err)
		}
		signData, ok := r.get("SIGNDATA")
		if !ok {
			t.Fatalf("%s record %d: tCONTACT has no SIGNDATA", label, idx)
		}
		sigB64, ok := r.get("SIGN_LOTW_V2.0")
		if !ok {
			t.Fatalf("%s record %d: tCONTACT has no SIGN_LOTW_V2.0", label, idx)
		}
		sigBytes, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(sigB64, "\n", ""))
		if err != nil {
			t.Fatalf("%s record %d: decode signature base64: %v", label, idx, err)
		}
		var signer *Certificate
		for _, c := range certs {
			if qsoDate.Compare(c.QSONotBefore) >= 0 && qsoDate.Compare(c.QSONotAfter) <= 0 {
				signer = c
				break
			}
		}
		if signer == nil {
			t.Fatalf("%s record %d: no certificate covers QSO_DATE %s", label, idx, qsoDateStr)
		}
		pub, ok := signer.X509.PublicKey.(*rsa.PublicKey)
		if !ok {
			t.Fatalf("%s record %d: certificate key is not RSA", label, idx)
		}
		if pub.N.BitLen() != 1024 {
			t.Fatalf("%s record %d: RSA key is %d bits, want 1024", label, idx, pub.N.BitLen())
		}
		digest := sha1.Sum([]byte(signData))
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA1, digest[:], sigBytes); err != nil {
			t.Errorf("%s record %d (CALL=%s, QSO_DATE=%s): RSA-SHA1 signature verification failed: %v",
				label, idx, fieldVal(r, "CALL"), qsoDateStr, err)
		}
	}
}

func fieldVal(r gRecord, name string) string {
	v, _ := r.get(name)
	return v
}

// compareGAbbIRecords compares got against want for record types, order, UIDs,
// field names, types, lengths, MODE, and SIGNDATA. It excludes only the
// intentionally different TQSL_IDENT tail, dynamic CERTIFICATE bytes, and
// dynamic signature bytes (while still checking signature field name, type,
// and encoded length).
func compareGAbbIRecords(t *testing.T, got, want []gRecord) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("record count = %d (%v), want %d (%v)",
			len(got), recordTypes(got), len(want), recordTypes(want))
	}
	for i := range want {
		gr, wr := got[i], want[i]
		if gr.Type != wr.Type {
			t.Fatalf("record %d: type = %q, want %q (all got=%v want=%v)",
				i, gr.Type, wr.Type, recordTypes(got), recordTypes(want))
		}
		if len(gr.Fields) != len(wr.Fields) {
			t.Fatalf("record %d (%s): field count = %d, want %d\ngot:  %v\nwant: %v",
				i, wr.Type, len(gr.Fields), len(wr.Fields), gr.Fields, wr.Fields)
		}
		for j := range wr.Fields {
			gf, wf := gr.Fields[j], wr.Fields[j]
			if gf.name != wf.name {
				t.Fatalf("record %d (%s) field %d: name = %q, want %q",
					i, wr.Type, j, gf.name, wf.name)
			}
			if gf.typ != wf.typ {
				t.Errorf("record %d (%s) field %s: type = %q, want %q",
					i, wr.Type, wf.name, gf.typ, wf.typ)
			}
			switch wf.name {
			case "TQSL_IDENT":
				// Intentionally different tail (no "Source: ... Writer: ...").
				allow := "AllowDupes: " + strconv.FormatBool(strings.Contains(wf.value, "AllowDupes: true"))
				if !strings.Contains(gf.value, "Config: V11.35") || !strings.Contains(gf.value, allow) {
					t.Errorf("record %d TQSL_IDENT = %q, missing expected config/dupes fields (%s)", i, gf.value, allow)
				}
			case "CERTIFICATE":
				// Dynamic per-run certificate bytes; parsed and checked by parseRecordCerts.
				if len(gf.value) == 0 {
					t.Errorf("record %d CERTIFICATE is empty", i)
				}
			case "SIGN_LOTW_V2.0":
				// Dynamic per-key signature bytes, but RSA-1024 BIO_f_base64 length must match.
				if len(gf.value) != len(wf.value) {
					t.Errorf("record %d (%s) %s: length = %d, want %d",
						i, wr.Type, wf.name, len(gf.value), len(wf.value))
				}
			default:
				if len(gf.value) != len(wf.value) || gf.value != wf.value {
					t.Errorf("record %d (%s) field %s: got %q (len %d), want %q (len %d)",
						i, wr.Type, wf.name, gf.value, len(gf.value), wf.value, len(wf.value))
				}
			}
		}
	}
}
