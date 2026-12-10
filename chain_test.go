package gabbi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

var chainTestNow = time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)

func chainTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func chainTestCert(t *testing.T, name string, key *ecdsa.PrivateKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, before, after time.Time, ca bool, serial int64) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name},
		NotBefore: before, NotAfter: after, BasicConstraintsValid: true, IsCA: ca,
	}
	if ca {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func chainTestFixture(t *testing.T) (leaf, ca, root *x509.Certificate) {
	t.Helper()
	rootKey, caKey, leafKey := chainTestKey(t), chainTestKey(t), chainTestKey(t)
	root = chainTestCert(t, "root", rootKey, nil, nil, chainTestNow.AddDate(-5, 0, 0), chainTestNow.AddDate(5, 0, 0), true, 1)
	ca = chainTestCert(t, "CA", caKey, root, rootKey, chainTestNow.AddDate(-4, 0, 0), chainTestNow.AddDate(1, 0, 0), true, 2)
	leaf = chainTestCert(t, "leaf", leafKey, ca, caKey, chainTestNow.AddDate(-2, 0, 0), chainTestNow.AddDate(2, 0, 0), false, 3)
	return
}

func TestVerifyChainStrict(t *testing.T) {
	leaf, ca, root := chainTestFixture(t)
	chain, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: chainTestNow})
	if err != nil {
		t.Fatal(err)
	}
	if len(chain) != 3 || !bytes.Equal(chain[0].Raw, leaf.Raw) || !bytes.Equal(chain[1].Raw, ca.Raw) || !bytes.Equal(chain[2].Raw, root.Raw) {
		t.Fatalf("chain = %v, want the supplied leaf, CA and root", chain)
	}
}

func TestVerifyChainExpiredCA(t *testing.T) {
	// A Production CA can expire before leaves it issued: the 2023 one
	// expires on 2027-06-29 (see VerifyChain).
	// TrustedQSL's tqsl_expired_is_ok accepts expired certificates:
	// openssl_cert.cpp:4335-4341, commit 9b30153.
	leaf, ca, root := chainTestFixture(t)
	now := chainTestNow.AddDate(1, 1, 0)
	_, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: now})
	if !errors.Is(err, ErrChain) || !strings.Contains(err.Error(), "depth 1") || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("strict expired CA: %v", err)
	}
	chain, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: now, AllowExpiredCA: true})
	if err != nil || len(chain) != 3 || !bytes.Equal(chain[1].Raw, ca.Raw) {
		t.Fatalf("allowed expired CA: chain %v, error %v", chain, err)
	}
}

func TestVerifyChainExpiredLeaf(t *testing.T) {
	leaf, ca, root := chainTestFixture(t)
	now := chainTestNow.AddDate(3, 0, 0)
	for _, tt := range []struct {
		name string
		opt  VerifyOptions
		ok   bool
	}{
		{"strict", VerifyOptions{Now: now}, false},
		{"CA only", VerifyOptions{Now: now, AllowExpiredCA: true}, false},
		{"leaf only with expired CA", VerifyOptions{Now: now, AllowExpiredLeaf: true}, false},
		{"both", VerifyOptions{Now: now, AllowExpiredLeaf: true, AllowExpiredCA: true}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, tt.opt)
			if tt.ok && err != nil || !tt.ok && !errors.Is(err, ErrChain) {
				t.Fatalf("error = %v, success = %v", err, tt.ok)
			}
		})
	}
}

func TestVerifyChainExpiredRoot(t *testing.T) {
	leaf, ca, root := chainTestFixture(t)
	now := chainTestNow.AddDate(6, 0, 0)
	_, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: now, AllowExpiredLeaf: true})
	if !errors.Is(err, ErrChain) {
		t.Fatalf("expired root and CA: %v", err)
	}
	chain, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: now, AllowExpiredLeaf: true, AllowExpiredCA: true})
	if err != nil || len(chain) != 3 || !bytes.Equal(chain[2].Raw, root.Raw) {
		t.Fatalf("allowed expired root: %v, %v", chain, err)
	}
}

func TestVerifyChainNotYetValid(t *testing.T) {
	leaf, ca, root := chainTestFixture(t)
	for _, now := range []time.Time{leaf.NotBefore.Add(-time.Second), ca.NotBefore.Add(-time.Second), root.NotBefore.Add(-time.Second)} {
		_, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: now, AllowExpiredLeaf: true, AllowExpiredCA: true})
		if !errors.Is(err, ErrChain) {
			t.Fatalf("not yet valid at %s: %v", now, err)
		}
	}
}

func TestVerifyChainNotYetValidCA(t *testing.T) {
	rootKey, caKey, leafKey := chainTestKey(t), chainTestKey(t), chainTestKey(t)
	root := chainTestCert(t, "root", rootKey, nil, nil, chainTestNow.AddDate(-3, 0, 0), chainTestNow.AddDate(3, 0, 0), true, 1)
	ca := chainTestCert(t, "future CA", caKey, root, rootKey, chainTestNow.AddDate(0, 1, 0), chainTestNow.AddDate(2, 0, 0), true, 2)
	leaf := chainTestCert(t, "leaf", leafKey, ca, caKey, chainTestNow.AddDate(-1, 0, 0), chainTestNow.AddDate(1, 0, 0), false, 3)
	_, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: chainTestNow, AllowExpiredLeaf: true, AllowExpiredCA: true})
	if !errors.Is(err, ErrChain) || !strings.Contains(err.Error(), "depth 1") || !strings.Contains(err.Error(), "not yet valid") {
		t.Fatalf("future CA accepted: %v", err)
	}
}

func TestVerifyChainNotYetValidRoot(t *testing.T) {
	rootKey, caKey, leafKey := chainTestKey(t), chainTestKey(t), chainTestKey(t)
	root := chainTestCert(t, "future root", rootKey, nil, nil, chainTestNow.AddDate(0, 1, 0), chainTestNow.AddDate(3, 0, 0), true, 1)
	ca := chainTestCert(t, "CA", caKey, root, rootKey, chainTestNow.AddDate(-2, 0, 0), chainTestNow.AddDate(2, 0, 0), true, 2)
	leaf := chainTestCert(t, "leaf", leafKey, ca, caKey, chainTestNow.AddDate(-1, 0, 0), chainTestNow.AddDate(1, 0, 0), false, 3)
	_, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: chainTestNow, AllowExpiredCA: true, AllowExpiredLeaf: true})
	if !errors.Is(err, ErrChain) || !strings.Contains(err.Error(), "depth 2") || !strings.Contains(err.Error(), "not yet valid") {
		t.Fatalf("future root: %v", err)
	}
}

func TestVerifyChainExpiredLeafOnly(t *testing.T) {
	rootKey, caKey, leafKey := chainTestKey(t), chainTestKey(t), chainTestKey(t)
	root := chainTestCert(t, "root", rootKey, nil, nil, chainTestNow.AddDate(-5, 0, 0), chainTestNow.AddDate(5, 0, 0), true, 1)
	ca := chainTestCert(t, "CA", caKey, root, rootKey, chainTestNow.AddDate(-4, 0, 0), chainTestNow.AddDate(4, 0, 0), true, 2)
	leaf := chainTestCert(t, "leaf", leafKey, ca, caKey, chainTestNow.AddDate(-2, 0, 0), chainTestNow.AddDate(-1, 0, 0), false, 3)
	chain, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: chainTestNow, AllowExpiredLeaf: true})
	if err != nil || len(chain) != 3 || !bytes.Equal(chain[0].Raw, leaf.Raw) {
		t.Fatalf("allowed expired leaf: %v, %v", chain, err)
	}
}

func TestVerifyChainRejectsMutatedCertificateFields(t *testing.T) {
	leaf, ca, root := chainTestFixture(t)
	// The certificate's signed DER, rather than caller-editable decoded fields,
	// decides its validity and signing key.
	ca.NotAfter = chainTestNow.AddDate(20, 0, 0)
	ca.PublicKey = root.PublicKey
	_, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: chainTestNow.AddDate(1, 1, 0)})
	if !errors.Is(err, ErrChain) {
		t.Fatalf("modified decoded fields bypassed expiry: %v", err)
	}
}

func TestVerifyChainReturnsSignedCertificateFields(t *testing.T) {
	leaf, ca, root := chainTestFixture(t)
	ca.NotBefore = chainTestNow.AddDate(20, 0, 0)
	chain, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: chainTestNow})
	if err != nil || len(chain) != 3 || chain[1].NotBefore.After(chainTestNow) {
		t.Fatalf("chain exposes mutated fields: %v, %v", chain, err)
	}
}

func TestVerifyChainValidityBoundaries(t *testing.T) {
	leaf, ca, root := chainTestFixture(t)
	for _, now := range []time.Time{leaf.NotBefore, ca.NotAfter} {
		if _, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: now}); err != nil {
			t.Fatalf("inclusive boundary %s: %v", now, err)
		}
	}
}

func TestVerifyChainNonOverlappingValidity(t *testing.T) {
	rootKey, caKey, leafKey := chainTestKey(t), chainTestKey(t), chainTestKey(t)
	root := chainTestCert(t, "root", rootKey, nil, nil, chainTestNow.AddDate(-5, 0, 0), chainTestNow.AddDate(5, 0, 0), true, 1)
	ca := chainTestCert(t, "expired CA", caKey, root, rootKey, chainTestNow.AddDate(-4, 0, 0), chainTestNow.AddDate(-2, 0, 0), true, 2)
	leaf := chainTestCert(t, "leaf", leafKey, ca, caKey, chainTestNow.AddDate(-1, 0, 0), chainTestNow.AddDate(1, 0, 0), false, 3)
	chain, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: chainTestNow, AllowExpiredCA: true})
	if err != nil || len(chain) != 3 || !bytes.Equal(chain[1].Raw, ca.Raw) {
		t.Fatalf("non-overlapping chain: %v, %v", chain, err)
	}
}

func TestVerifyChainAlternativePaths(t *testing.T) {
	rootKey, caKey, leafKey := chainTestKey(t), chainTestKey(t), chainTestKey(t)
	root := chainTestCert(t, "root", rootKey, nil, nil, chainTestNow.AddDate(-5, 0, 0), chainTestNow.AddDate(5, 0, 0), true, 1)
	bad := chainTestCert(t, "CA", caKey, root, rootKey, chainTestNow.AddDate(0, 1, 0), chainTestNow.AddDate(2, 0, 0), true, 2)
	good := chainTestCert(t, "CA", caKey, root, rootKey, chainTestNow.AddDate(-2, 0, 0), chainTestNow.AddDate(-1, 0, 0), true, 3)
	leaf := chainTestCert(t, "leaf", leafKey, good, caKey, chainTestNow.AddDate(-1, 0, 0), chainTestNow.AddDate(1, 0, 0), false, 4)
	chain, err := VerifyChain(leaf, []*x509.Certificate{bad, good}, []*x509.Certificate{root}, VerifyOptions{Now: chainTestNow, AllowExpiredCA: true})
	if err != nil || len(chain) != 3 || !bytes.Equal(chain[1].Raw, good.Raw) {
		t.Fatalf("alternative chain = %v, error %v", chain, err)
	}
}

func TestVerifyChainCorruptedSignatureWithExpiryAllowed(t *testing.T) {
	leaf, ca, root := chainTestFixture(t)
	der := bytes.Clone(leaf.Raw)
	der[len(der)-1] ^= 1
	tampered, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyChain(tampered, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: chainTestNow.AddDate(3, 0, 0), AllowExpiredCA: true, AllowExpiredLeaf: true})
	var authorityErr x509.UnknownAuthorityError
	if !errors.Is(err, ErrChain) || !errors.As(err, &authorityErr) || !strings.Contains(err.Error(), "depth unavailable") || !strings.Contains(err.Error(), "ECDSA verification failure") {
		t.Fatalf("corrupted signature diagnostic: %v", err)
	}
}

func TestVerifyChainConstraintsWithExpiryAllowed(t *testing.T) {
	rootKey, issuerKey, leafKey := chainTestKey(t), chainTestKey(t), chainTestKey(t)
	root := chainTestCert(t, "root", rootKey, nil, nil, chainTestNow.AddDate(-5, 0, 0), chainTestNow.AddDate(5, 0, 0), true, 1)
	issuer := chainTestCert(t, "not a CA", issuerKey, root, rootKey, chainTestNow.AddDate(-4, 0, 0), chainTestNow.AddDate(-2, 0, 0), false, 2)
	leaf := chainTestCert(t, "leaf", leafKey, issuer, issuerKey, chainTestNow.AddDate(-1, 0, 0), chainTestNow.AddDate(1, 0, 0), false, 3)
	_, err := VerifyChain(leaf, []*x509.Certificate{issuer}, []*x509.Certificate{root}, VerifyOptions{Now: chainTestNow, AllowExpiredCA: true})
	var authorityErr x509.UnknownAuthorityError
	if !errors.Is(err, ErrChain) || !errors.As(err, &authorityErr) || !strings.Contains(err.Error(), "depth unavailable") || !strings.Contains(err.Error(), "cannot sign") {
		t.Fatalf("non-CA issuer diagnostic: %v", err)
	}
}

func TestVerifyChainExpiredLeafWithoutVerifiablePath(t *testing.T) {
	leaf, ca, root := chainTestFixture(t)
	der := bytes.Clone(leaf.Raw)
	der[len(der)-1] ^= 1
	tampered, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	_, err = VerifyChain(tampered, []*x509.Certificate{ca}, []*x509.Certificate{root}, VerifyOptions{Now: leaf.NotAfter.Add(time.Second), AllowExpiredCA: true})
	var invalid x509.CertificateInvalidError
	if !errors.Is(err, ErrChain) || !errors.As(err, &invalid) || invalid.Reason != x509.Expired || !strings.Contains(err.Error(), "depth 0") || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired leaf diagnostic: %v", err)
	}
}

func TestVerifyChainAmbiguousCandidateFailureDepth(t *testing.T) {
	rootKey, issuerKey, leafKey := chainTestKey(t), chainTestKey(t), chainTestKey(t)
	root := chainTestCert(t, "root", rootKey, nil, nil, chainTestNow.AddDate(-5, 0, 0), chainTestNow.AddDate(5, 0, 0), true, 1)
	issuer := chainTestCert(t, "issuer", issuerKey, root, rootKey, chainTestNow.AddDate(-2, 0, 0), chainTestNow.AddDate(2, 0, 0), true, 2)
	leaf := chainTestCert(t, "leaf", leafKey, issuer, issuerKey, chainTestNow.AddDate(-1, 0, 0), chainTestNow.AddDate(1, 0, 0), false, 3)
	// An unrelated root leaves the issuer without a verified path. The error's
	// certificate can be an intermediate, whose depth cannot be inferred safely.
	unrelatedKey := chainTestKey(t)
	unrelated := chainTestCert(t, "unrelated", unrelatedKey, nil, nil, chainTestNow.AddDate(-5, 0, 0), chainTestNow.AddDate(5, 0, 0), true, 4)
	_, err := VerifyChain(leaf, []*x509.Certificate{issuer}, []*x509.Certificate{unrelated}, VerifyOptions{Now: chainTestNow})
	var authorityErr x509.UnknownAuthorityError
	if !errors.Is(err, ErrChain) || !errors.As(err, &authorityErr) || !strings.Contains(err.Error(), "depth unavailable") || !strings.Contains(err.Error(), "unknown authority") {
		t.Fatalf("untrusted issuer diagnostic: %v", err)
	}
}

func TestVerifyChainAlternativeCAAfterConstraintFailure(t *testing.T) {
	rootKey, issuerKey, leafKey := chainTestKey(t), chainTestKey(t), chainTestKey(t)
	root := chainTestCert(t, "root", rootKey, nil, nil, chainTestNow.AddDate(-5, 0, 0), chainTestNow.AddDate(5, 0, 0), true, 1)
	bad := chainTestCert(t, "issuer", issuerKey, root, rootKey, chainTestNow.AddDate(-2, 0, 0), chainTestNow.AddDate(2, 0, 0), false, 2)
	good := chainTestCert(t, "issuer", issuerKey, root, rootKey, chainTestNow.AddDate(-2, 0, 0), chainTestNow.AddDate(2, 0, 0), true, 3)
	leaf := chainTestCert(t, "leaf", leafKey, good, issuerKey, chainTestNow.AddDate(-1, 0, 0), chainTestNow.AddDate(1, 0, 0), false, 4)
	chain, err := VerifyChain(leaf, []*x509.Certificate{bad, good}, []*x509.Certificate{root}, VerifyOptions{Now: chainTestNow})
	if err != nil || len(chain) != 3 || !bytes.Equal(chain[1].Raw, good.Raw) {
		t.Fatalf("valid alternative after rejected issuer: %v, %v", chain, err)
	}
}

func TestVerifyChainDirectTrustUsesLeafExpiryPolicy(t *testing.T) {
	leaf, _, _ := chainTestFixture(t)
	now := leaf.NotAfter.Add(time.Second)
	_, err := VerifyChain(leaf, nil, []*x509.Certificate{leaf}, VerifyOptions{Now: now, AllowExpiredCA: true})
	if !errors.Is(err, ErrChain) {
		t.Fatalf("CA allowance accepted expired trusted leaf: %v", err)
	}
	chain, err := VerifyChain(leaf, nil, []*x509.Certificate{leaf}, VerifyOptions{Now: now, AllowExpiredLeaf: true})
	if err != nil || len(chain) != 1 || !bytes.Equal(chain[0].Raw, leaf.Raw) {
		t.Fatalf("leaf allowance: %v, %v", chain, err)
	}
}

func TestVerifyChainInvalidInputs(t *testing.T) {
	leaf, ca, root := chainTestFixture(t)
	other, _, _ := chainTestFixture(t)
	for _, tt := range []struct {
		name         string
		leaf         *x509.Certificate
		inter, roots []*x509.Certificate
	}{
		{"nil leaf", nil, nil, []*x509.Certificate{root}},
		{"no roots", leaf, []*x509.Certificate{ca}, nil},
		{"nil root", leaf, nil, []*x509.Certificate{nil}},
		{"nil intermediate", leaf, []*x509.Certificate{nil}, []*x509.Certificate{root}},
		{"malformed leaf", &x509.Certificate{}, nil, []*x509.Certificate{root}},
		{"malformed CA", leaf, []*x509.Certificate{{Raw: []byte{1}}}, []*x509.Certificate{root}},
		{"malformed root", leaf, nil, []*x509.Certificate{{Raw: []byte{1}}}},
		{"unknown root", leaf, []*x509.Certificate{ca}, []*x509.Certificate{other}},
		{"bad signature", other, []*x509.Certificate{ca}, []*x509.Certificate{root}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := VerifyChain(tt.leaf, tt.inter, tt.roots, VerifyOptions{Now: chainTestNow, AllowExpiredCA: true, AllowExpiredLeaf: true})
			if !errors.Is(err, ErrChain) {
				t.Fatalf("got %v, want ErrChain", err)
			}
		})
	}
}

func TestVerifyChainZeroNow(t *testing.T) {
	key := chainTestKey(t)
	now := time.Now()
	root := chainTestCert(t, "root", key, nil, nil, now.Add(-time.Hour), now.Add(time.Hour), true, 1)
	if _, err := VerifyChain(root, nil, []*x509.Certificate{root}, VerifyOptions{}); err != nil {
		t.Fatal(err)
	}
}

// readCA parses testdata/ca/name.der, a public ARRL CA certificate.
func readCA(t *testing.T, name string) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(readTestdata(t, "ca/"+name+".der"))
	if err != nil {
		t.Fatalf("parse testdata/ca/%s.der: %v", name, err)
	}
	return c
}

// TestVerifyChainARRL verifies ARRL's own CA certificates, each Production
// CA taken as the leaf under its root. The 2023 Production CA (0A) expires
// at 2027-06-29 15:00:19 GMT and its root (B6DC0911164D9C51) in 2033. The
// 2019 Production CA (...B789) expired on 2023-06-19 and its root
// (83FF0D4BEDE0CB43) on 2025-06-06, so that chain verifies today only with
// both expiry flags. The rows with both flags agree with
// testdata/verify/openssl.txt, which TestVerifyChainMatchesTrustedQSL
// checks line by line.
func TestVerifyChainARRL(t *testing.T) {
	root2023, ca2023 := readCA(t, "b6dc0911164d9c51"), readCA(t, "0a")
	root2015, ca2019 := readCA(t, "83ff0d4bede0cb43"), readCA(t, "577d40a73374699002690b7b146076e8cbb9b789")
	day := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	expiry := time.Date(2027, 6, 29, 15, 0, 19, 0, time.UTC)
	both := VerifyOptions{AllowExpiredLeaf: true, AllowExpiredCA: true}
	with := func(o VerifyOptions, now time.Time) VerifyOptions { o.Now = now; return o }

	tests := []struct {
		name       string
		leaf, root *x509.Certificate
		opt        VerifyOptions
		ok         bool
	}{
		{"2023 CA, 2026-12-09", ca2023, root2023, VerifyOptions{Now: day}, true},
		{"2023 CA, at its expiry", ca2023, root2023, VerifyOptions{Now: expiry}, true},
		{"2023 CA, a second after its expiry", ca2023, root2023, VerifyOptions{Now: expiry.Add(time.Second)}, false},
		{"2023 CA, 2027-07-01", ca2023, root2023, VerifyOptions{Now: time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)}, false},
		{"2023 CA, 2027-07-01, expired leaf allowed", ca2023, root2023,
			VerifyOptions{Now: time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC), AllowExpiredLeaf: true}, true},
		{"2023 CA, 2027-07-01, expired CA allowed", ca2023, root2023,
			VerifyOptions{Now: time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC), AllowExpiredCA: true}, false},
		{"2019 CA, 2026-12-09", ca2019, root2015, VerifyOptions{Now: day}, false},
		{"2019 CA, 2026-12-09, expired leaf allowed", ca2019, root2015, VerifyOptions{Now: day, AllowExpiredLeaf: true}, false},
		{"2019 CA, 2026-12-09, expired CA allowed", ca2019, root2015, VerifyOptions{Now: day, AllowExpiredCA: true}, false},
		{"2019 CA, 2026-12-09, both", ca2019, root2015, with(both, day), true},
		{"2019 CA, 2022-01-01", ca2019, root2015, VerifyOptions{Now: time.Date(2022, 1, 1, 0, 0, 0, 0, time.UTC)}, true},
		{"2023 CA and root expired, both", ca2023, root2023, with(both, time.Date(2034, 1, 1, 0, 0, 0, 0, time.UTC)), true},
		{"2023 CA, 2027-07-01, both", ca2023, root2023, with(both, time.Date(2027, 7, 1, 0, 0, 0, 0, time.UTC)), true},
		{"2023 CA under the 2015 root, both", ca2023, root2015, with(both, day), false},
		{"2019 CA under the 2023 root", ca2019, root2023, with(both, day), false},
		{"2023 CA before it was issued, both", ca2023, root2023, with(both, time.Date(2023, 6, 29, 15, 0, 18, 0, time.UTC)), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			chain, err := VerifyChain(tt.leaf, nil, []*x509.Certificate{tt.root}, tt.opt)
			if !tt.ok {
				if !errors.Is(err, ErrChain) {
					t.Fatalf("VerifyChain = %v, want ErrChain", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("VerifyChain: %v", err)
			}
			if len(chain) != 2 || !chain[0].Equal(tt.leaf) || !chain[1].Equal(tt.root) {
				t.Errorf("chain = %v, want the CA and its root", chain)
			}
		})
	}
}

// TestVerifyChainTrustedQSLParity checks that VerifyOptions with both
// expiry flags accepts what TrustedQSL accepts when it imports a CA or user
// certificate (openssl_cert.cpp:4484, 4535) and exports a .p12 (2583).
// Those paths pass tqsl_expired_is_ok to OpenSSL's verifier
// (openssl_cert.cpp:4335-4341), which accepts X509_V_ERR_CERT_HAS_EXPIRED
// at any depth and leaves every other error fatal. Root import uses
// tqsl_self_signed_is_ok (4323-4333) and checks only the self-signature;
// VerifyChain trusts the roots it is given instead.
func TestVerifyChainTrustedQSLParity(t *testing.T) {
	now := chainTestNow
	past, future := now.AddDate(-10, 0, 0), now.AddDate(10, 0, 0)
	expired := [2]time.Time{past, now.AddDate(-1, 0, 0)}
	valid := [2]time.Time{past, future}
	early := [2]time.Time{now.AddDate(0, 1, 0), future}

	type dates struct{ root, ca, leaf [2]time.Time }
	tests := []struct {
		name string
		d    dates
		ok   bool
	}{
		{"all valid", dates{valid, valid, valid}, true},
		{"expired leaf", dates{valid, valid, expired}, true},
		{"expired CA", dates{valid, expired, valid}, true},
		{"expired root", dates{expired, valid, valid}, true},
		{"all expired", dates{expired, expired, expired}, true},
		{"leaf not yet valid", dates{valid, valid, early}, false},
		{"CA not yet valid", dates{valid, early, valid}, false},
		{"root not yet valid", dates{early, valid, valid}, false},
	}
	both := VerifyOptions{Now: now, AllowExpiredLeaf: true, AllowExpiredCA: true}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rootKey, caKey, leafKey := chainTestKey(t), chainTestKey(t), chainTestKey(t)
			root := chainTestCert(t, "root", rootKey, nil, nil, tt.d.root[0], tt.d.root[1], true, 1)
			ca := chainTestCert(t, "CA", caKey, root, rootKey, tt.d.ca[0], tt.d.ca[1], true, 2)
			leaf := chainTestCert(t, "leaf", leafKey, ca, caKey, tt.d.leaf[0], tt.d.leaf[1], false, 3)
			_, err := VerifyChain(leaf, []*x509.Certificate{ca}, []*x509.Certificate{root}, both)
			if tt.ok && err != nil || !tt.ok && !errors.Is(err, ErrChain) {
				t.Fatalf("VerifyChain = %v, want success %v", err, tt.ok)
			}
		})
	}

	t.Run("bad signature", func(t *testing.T) {
		leaf, ca, root := chainTestFixture(t)
		der := bytes.Clone(leaf.Raw)
		der[len(der)-1] ^= 1
		bad, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := VerifyChain(bad, []*x509.Certificate{ca}, []*x509.Certificate{root}, both); !errors.Is(err, ErrChain) {
			t.Fatalf("VerifyChain = %v, want ErrChain", err)
		}
	})
	t.Run("missing issuer", func(t *testing.T) {
		leaf, _, root := chainTestFixture(t)
		if _, err := VerifyChain(leaf, nil, []*x509.Certificate{root}, both); !errors.Is(err, ErrChain) {
			t.Fatalf("VerifyChain = %v, want ErrChain", err)
		}
	})
}

// TestVerifyChainMatchesTrustedQSL compares VerifyChain, with both expiry
// flags set, against testdata/verify/openssl.txt: OpenSSL's
// X509_verify_cert run on the ARRL CA certificates with a callback that
// accepts what tqsl_expired_is_ok accepts (openssl_cert.cpp:4335-4341). A
// bad signature and a chain with an intermediate cannot be built from those
// files; TestVerifyChainTrustedQSLParity covers them with synthetic chains.
func TestVerifyChainMatchesTrustedQSL(t *testing.T) {
	n := 0
	for i, line := range strings.Split(string(readTestdata(t, "verify/openssl.txt")), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, "\t")
		var now time.Time
		var err error
		if len(f) == 5 {
			now, err = time.Parse(time.RFC3339, f[2])
		}
		if len(f) != 5 || err != nil || (f[3] != "OK" && f[3] != "FAIL") {
			t.Fatalf("testdata/verify/openssl.txt:%d: malformed line %q", i+1, line)
		}
		n++
		leaf, root := readCA(t, f[0]), readCA(t, f[1])
		_, err = VerifyChain(leaf, nil, []*x509.Certificate{root},
			VerifyOptions{Now: now, AllowExpiredCA: true, AllowExpiredLeaf: true})
		if (err == nil) != (f[3] == "OK") {
			t.Errorf("%s under %s at %s: VerifyChain = %v, OpenSSL %s (%s)", f[0], f[1], f[2], err, f[3], f[4])
		}
	}
	if n < 15 {
		t.Fatalf("read %d cases, want at least 15", n)
	}
}
