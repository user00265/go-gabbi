package gabbi

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// ARRL object identifiers under the private enterprise arc
// 1.3.6.1.4.1.12348.1 (tqsllib.cpp:64-96). They are strings, compared with
// asn1.ObjectIdentifier.String, so the package holds no mutable state.
const (
	oidCallsign     = "1.3.6.1.4.1.12348.1.1" // AROcallsign, a subject attribute
	oidQSONotBefore = "1.3.6.1.4.1.12348.1.2" // QSONotBeforeDate extension
	oidQSONotAfter  = "1.3.6.1.4.1.12348.1.3" // QSONotAfterDate extension
	oidDXCC         = "1.3.6.1.4.1.12348.1.4" // dxccEntity extension
	oidSupersedes   = "1.3.6.1.4.1.12348.1.5" // supercededCertificate extension
)

// maxKeyBits is the largest RSA key TrustedQSL can sign with. It writes each
// signature into a 129-byte buffer (location.cpp:3826), so a 2048-bit
// signature does not fit.
const maxKeyBits = 1024

// Certificate is a callsign certificate with the ARRL fields read out.
type Certificate struct {
	// X509 is the parsed certificate.
	X509 *x509.Certificate
	// Callsign is the AROcallsign subject attribute.
	Callsign string
	// DXCC is the dxccEntity extension, or 0 when the certificate has none.
	DXCC int
	// QSONotBefore and QSONotAfter bound the QSO dates the certificate may
	// sign, inclusive at both ends. This range is separate from the
	// certificate's own validity period. Either is the zero Date when the
	// certificate does not carry it; TrustedQSL skips a certificate with no
	// QSONotAfter when choosing one to sign with.
	QSONotBefore, QSONotAfter Date
	// Supersedes names the certificate this one replaces, or is nil.
	Supersedes *Superseded
}

// Superseded is the supercededCertificate extension, which names the
// certificate this one replaces as "<issuer>;<decimal serial>".
type Superseded struct {
	// Raw is the extension value as stored. TrustedQSL compares it as a
	// string with the older certificate's issuer and serial and never
	// parses it (openssl_cert.cpp:1037-1068). [Sign] compares Raw the same
	// way and ignores Issuer and Serial, so a Superseded built by hand needs
	// Raw set.
	Raw string
	// Issuer and Serial are read from Raw on a best-effort basis, splitting
	// at the last ';'. They are set only when the issuer is not empty and
	// the serial is one or more decimal digits; otherwise Issuer is "" and
	// Serial is nil. Issuer is in OpenSSL's one-line form as ARRL writes it,
	// for example "/C=US/.../Email=lotw@arrl.org".
	Issuer string
	Serial *big.Int
}

// ParseCertificate reads the ARRL fields from a callsign certificate.
//
// A certificate whose subject or issuer name OpenSSL cannot decode, such as
// a name with an INTEGER or VisibleString attribute value or a name over
// 1 MiB, gives an error wrapping [ErrNoCertificate]: d2i_X509 fails on it,
// so TrustedQSL never loads it. Go's parser accepts some of these names.
//
// The callsign comes from the AROcallsign subject attribute; a certificate
// without one is not a callsign certificate and gives an error wrapping
// [ErrNoCertificate], as TrustedQSL rejects it on import
// (openssl_cert.cpp:2955). The QSO dates, DXCC entity and superseded
// certificate come from extensions whose OCTET STRING holds raw ASCII, which
// is how TrustedQSL reads them (openssl_cert.cpp:5414-5466). Each is
// optional. A QSO date or DXCC value that is present and malformed gives an
// error wrapping [ErrNoCertificate] that names the OID.
//
// The QSO dates are read as tqsl_initDate reads them, so 2020-02-30 is
// accepted. A date part outside int32 is an error, where TrustedQSL keeps
// its low 32 bits without a check (tqsllib.cpp:966-983). A date value
// longer than 38 bytes is an error: TrustedQSL cannot read it
// (openssl_cert.cpp:1966-2014, 5446) and skips the certificate when it picks
// one to sign with (tqslconvert.cpp:588-593). A DXCC value longer than 39
// bytes is an error too: TrustedQSL cannot read it
// (openssl_cert.cpp:2066-2090), and its certificate search for that QSO then
// ends without a match (tqslconvert.cpp:583-584). A DXCC value is read
// as strtol reads it (openssl_cert.cpp:2083-2088): leading white space, an
// optional sign, and any text after the digits is ignored. It is stricter only
// in needing at least one digit and in refusing a negative or out-of-range
// value, which strtol would return or clamp.
//
// The superseded value never causes an error; see [Superseded]. A value
// longer than 254 bytes leaves Supersedes nil, because TrustedQSL cannot
// read it into its 256-byte buffer (openssl_cert.cpp:1037, 5446).
func ParseCertificate(c *x509.Certificate) (*Certificate, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil certificate", ErrNoCertificate)
	}
	if err := checkNames(c); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrNoCertificate, err)
	}
	cert := &Certificate{X509: c}
	for _, n := range c.Subject.Names {
		if n.Type.String() != oidCallsign {
			continue
		}
		if s, ok := n.Value.(string); ok && s != "" {
			cert.Callsign = s
			break
		}
	}
	if cert.Callsign == "" {
		return nil, fmt.Errorf("%w: no AROcallsign", ErrNoCertificate)
	}
	for _, e := range c.Extensions {
		var err error
		oid := e.Id.String()
		switch oid {
		case oidQSONotBefore:
			cert.QSONotBefore, err = certDate(e.Value)
		case oidQSONotAfter:
			cert.QSONotAfter, err = certDate(e.Value)
		case oidDXCC:
			if len(e.Value) > maxDXCCLen {
				err = fmt.Errorf("DXCC entity is %d bytes, TrustedQSL reads at most %d", len(e.Value), maxDXCCLen)
			} else {
				cert.DXCC, err = parseDXCC(string(e.Value))
			}
		case oidSupersedes:
			if len(e.Value) <= maxSupersededLen {
				cert.Supersedes = parseSuperseded(string(e.Value))
			}
		default:
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("%w: extension %s: %w", ErrNoCertificate, oid, err)
		}
	}
	return cert, nil
}

// checkNames returns an error when OpenSSL cannot decode c's subject or
// issuer name. d2i_X509 then fails, so TrustedQSL cannot load c at all.
func checkNames(c *x509.Certificate) error {
	if _, ok := parseNameEntries(c.RawSubject); !ok {
		return errors.New("OpenSSL cannot decode the subject name")
	}
	if _, ok := parseNameEntries(c.RawIssuer); !ok {
		return errors.New("OpenSSL cannot decode the issuer name")
	}
	return nil
}

// parseDXCC reads the dxccEntity value. TrustedQSL uses strtol(buf, NULL, 10)
// (openssl_cert.cpp:2083-2088), which skips leading white space, takes an
// optional sign and stops at the first non-digit. This parse keeps those
// leading-number rules but is stricter: it requires at least one digit and
// rejects negative and out-of-range numbers, which strtol would return or
// clamp.
func parseDXCC(s string) (int, error) {
	i := 0
	for i < len(s) && isCSpace(s[i]) {
		i++
	}
	neg := false
	if i < len(s) && (s[i] == '+' || s[i] == '-') {
		neg = s[i] == '-'
		i++
	}
	start := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == start {
		return 0, fmt.Errorf("invalid DXCC entity %q", s)
	}
	n, err := strconv.Atoi(s[start:i])
	if err != nil {
		return 0, fmt.Errorf("invalid DXCC entity %q", s)
	}
	if neg && n != 0 {
		return 0, fmt.Errorf("negative DXCC entity %q", s)
	}
	return n, nil
}

// maxQSODateLen is the longest QSO date value TrustedQSL reads. It passes
// a 40-byte buffer with a length of 39 (openssl_cert.cpp:1968-1969,
// 1993-1994), and tqsl_get_cert_ext fails on a value longer than that less
// one (5446).
const maxQSODateLen = 38

// maxDXCCLen is the longest dxccEntity value TrustedQSL reads. It passes a
// 40-byte buffer with a length of 40 (openssl_cert.cpp:2067-2068), and
// tqsl_get_cert_ext fails on a value longer than that less one (5446).
const maxDXCCLen = 39

// certDate reads a QSO date extension value as TrustedQSL does: with
// tqsl_initDate, after the length check of tqsl_get_cert_ext.
func certDate(v []byte) (Date, error) {
	if len(v) > maxQSODateLen {
		return Date{}, fmt.Errorf("%w: %d bytes, TrustedQSL reads at most %d", ErrInvalidDate, len(v), maxQSODateLen)
	}
	return initDate(string(v))
}

// maxSupersededLen is the longest supercededCertificate value TrustedQSL
// reads. It passes its 256-byte buffer with a length of 255
// (openssl_cert.cpp:1037), and tqsl_get_cert_ext fails on a value longer
// than that less one (5446).
const maxSupersededLen = 254

// parseSuperseded keeps s as Raw and fills Issuer and Serial when s has the
// "<issuer>;<decimal serial>" form (openssl_cert.cpp:1056). The issuer is a
// one-line DN that may itself hold ';', so the split is on the last one.
func parseSuperseded(s string) *Superseded {
	sup := &Superseded{Raw: s}
	i := strings.LastIndexByte(s, ';')
	serial := s[i+1:]
	if i <= 0 || serial == "" || strings.TrimLeft(serial, "0123456789") != "" {
		return sup
	}
	sup.Issuer = s[:i]
	sup.Serial, _ = new(big.Int).SetString(serial, 10)
	return sup
}

// Credential pairs a callsign certificate with the key that signs for it.
// Build one with [NewCredential] or [LoadPKCS12].
type Credential struct {
	// Cert is the callsign certificate.
	Cert *Certificate
	// Signer holds the certificate's private key. It may live in memory, a
	// KMS or an HSM.
	Signer crypto.Signer
}

// NewCredential checks that s can sign for c and returns the pair.
//
// The checks run in this order. The signer's public key must be RSA, and at
// most 1024 bits because TrustedQSL cannot hold a longer signature
// (location.cpp:3826); otherwise the error wraps [ErrUnsupportedKey]. It must
// then equal the certificate's public key, or the error wraps
// [ErrCertMismatch].
func NewCredential(c *Certificate, s crypto.Signer) (Credential, error) {
	if err := checkCredential(c, s); err != nil {
		return Credential{}, err
	}
	return Credential{Cert: c, Signer: s}, nil
}

// checkCredential runs the checks NewCredential documents. The Writer runs
// them again, since a Credential can also be built as a literal.
func checkCredential(c *Certificate, s crypto.Signer) error {
	if c == nil || c.X509 == nil {
		return fmt.Errorf("%w: nil certificate", ErrNoCertificate)
	}
	pub, err := signerRSAPublic(s)
	if err != nil {
		return err
	}
	if bits := pub.N.BitLen(); bits > maxKeyBits {
		return fmt.Errorf("%w: RSA key is %d bits, TrustedQSL signs with at most %d",
			ErrUnsupportedKey, bits, maxKeyBits)
	}
	if !pub.Equal(c.X509.PublicKey) {
		return fmt.Errorf("%w: signer key is not the key of %s's certificate", ErrCertMismatch, c.Callsign)
	}
	return nil
}

// checkSignerNil returns ErrNoKey for a nil signer, including a typed nil
// *rsa.PrivateKey, whose Public method panics.
func checkSignerNil(s crypto.Signer) error {
	if k, ok := s.(*rsa.PrivateKey); s == nil || (ok && k == nil) {
		return fmt.Errorf("%w: nil signer", ErrNoKey)
	}
	return nil
}

// signerRSAPublic returns the signer's RSA public key. A nil signer gives
// ErrNoKey; a key that is not RSA, or has no modulus, gives
// ErrUnsupportedKey, so comparing the result with Equal cannot panic.
func signerRSAPublic(s crypto.Signer) (*rsa.PublicKey, error) {
	if err := checkSignerNil(s); err != nil {
		return nil, err
	}
	pub, ok := s.Public().(*rsa.PublicKey)
	if !ok || pub == nil || pub.N == nil {
		return nil, fmt.Errorf("%w: %T is not an RSA public key", ErrUnsupportedKey, s.Public())
	}
	return pub, nil
}

// LoadPKCS12 reads a .p12 file exported by TrustedQSL and returns the
// callsign credential and the remaining certificates in file order. These
// are normally the ARRL CA chain, but can include other user certificates.
//
// TrustedQSL usually exports without a password, so password may be empty.
// A file without a MAC gives an error wrapping [ErrUnprotected], whatever
// the password; TrustedQSL always writes a MAC (openssl_cert.cpp:2699) and
// reports a file without one as a wrong password (2874-2877). A wrong
// password gives an error wrapping [ErrPassword].
//
// As TrustedQSL does (2933-2959), LoadPKCS12 treats a certificate as a CA
// when its basicConstraints extension says so, and requires every other
// certificate in the file to have an AROcallsign subject entry; one without
// gives an error wrapping [ErrNoCertificate]. A certificate of any kind,
// CA certificates included, whose subject or issuer name OpenSSL cannot
// decode also gives an error wrapping [ErrNoCertificate], since TrustedQSL's
// import fails on it (2909-2912). TrustedQSL also refuses a private key in a
// plain, unencrypted key bag (3104-3107). go-pkcs12 reads such a key without
// saying how it was stored, so LoadPKCS12 cannot detect it.
//
// The user certificate is the one whose public key matches the private key,
// wherever it sits in the file. A file without a certificate gives
// [ErrNoCertificate], one without a key gives [ErrNoKey], a key that matches
// no certificate gives [ErrCertMismatch], and a key TrustedQSL cannot sign
// with gives [ErrUnsupportedKey]. Any other decoding failure, such as
// malformed or unsupported PKCS#12 data, is returned wrapping go-pkcs12's
// own error and no gabbi sentinel.
//
// The password never appears in returned errors. Go strings cannot be
// cleared, so callers that care should drop their copy promptly.
func LoadPKCS12(data []byte, password string) (Credential, []*x509.Certificate, error) {
	if password == "" {
		// go-pkcs12 accepts an empty password for a file without a MAC
		// and refuses any other with p12NoMAC.
		if _, _, _, err := pkcs12.DecodeChain(data, p12Probe); err != nil && err.Error() == p12NoMAC {
			return Credential{}, nil, mapPKCS12Error(err)
		}
	}
	key, first, cas, err := pkcs12.DecodeChain(data, password)
	if err != nil {
		return Credential{}, nil, mapPKCS12Error(err)
	}
	all := append([]*x509.Certificate{first}, cas...)
	for i, c := range all {
		if err := checkNames(c); err != nil {
			return Credential{}, nil, fmt.Errorf("%w: certificate %d in the file: %w", ErrNoCertificate, i+1, err)
		}
		isCA := c.BasicConstraintsValid && c.IsCA
		if !isCA && !hasCallsign(c.RawSubject) {
			return Credential{}, nil, fmt.Errorf("%w: certificate %d in the file is not a CA and has no AROcallsign",
				ErrNoCertificate, i+1)
		}
	}

	signer, ok := key.(crypto.Signer)
	if !ok {
		return Credential{}, nil, fmt.Errorf("%w: %T is not a signing key", ErrUnsupportedKey, key)
	}
	pub, ok := signer.Public().(*rsa.PublicKey)
	if !ok {
		return Credential{}, nil, fmt.Errorf("%w: %T is not an RSA public key", ErrUnsupportedKey, signer.Public())
	}

	// DecodeChain takes the first certificate bag as the leaf. TrustedQSL
	// writes the user certificate first, but pick it by key to be sure.
	leaf := -1
	for i, c := range all {
		if pub.Equal(c.PublicKey) {
			leaf = i
			break
		}
	}
	if leaf < 0 {
		return Credential{}, nil, fmt.Errorf("%w: no certificate in the file matches the private key", ErrCertMismatch)
	}
	chain := make([]*x509.Certificate, 0, len(all)-1)
	chain = append(chain, all[:leaf]...)
	chain = append(chain, all[leaf+1:]...)

	cert, err := ParseCertificate(all[leaf])
	if err != nil {
		return Credential{}, nil, err
	}
	cred, err := NewCredential(cert, signer)
	if err != nil {
		return Credential{}, nil, err
	}
	return cred, chain, nil
}

// hasCallsign reports whether the DER name has an AROcallsign entry that
// TrustedQSL can read. tqsl_get_name_entry skips an entry whose value, as a
// C string, does not fit its 256-byte buffer (openssl_cert.cpp:4118-4127,
// 4145-4152).
func hasCallsign(name []byte) bool {
	ents, _ := parseNameEntries(name)
	for _, e := range ents {
		if e.oid.String() != oidCallsign {
			continue
		}
		v := e.data
		if i := bytes.IndexByte(v, 0); i >= 0 {
			v = v[:i]
		}
		if len(v) <= 255 {
			return true
		}
	}
	return false
}

// p12Probe is the password LoadPKCS12 tries when the caller's is empty, only
// to learn whether the file has a MAC.
const p12Probe = "gabbi MAC probe"

// Error messages go-pkcs12 v0.8.0 builds with errors.New rather than
// exporting as sentinels (pkcs12.go:494, 497, 571). They can only be matched
// by text, so recheck them whenever go-pkcs12 is upgraded.
const (
	p12NoMAC  = "pkcs12: no MAC in data"
	p12NoCert = "pkcs12: certificate missing"
	p12NoKey  = "pkcs12: private key missing"
)

// mapPKCS12Error maps the go-pkcs12 errors that have a gabbi meaning to the
// matching sentinel. Any other error is wrapped without a sentinel. The
// original error always stays in the chain for errors.Is and errors.As.
func mapPKCS12Error(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, pkcs12.ErrIncorrectPassword):
		return fmt.Errorf("%w: %w", ErrPassword, err)
	case err.Error() == p12NoMAC:
		return fmt.Errorf("%w: %w", ErrUnprotected, err)
	case err.Error() == p12NoCert:
		return fmt.Errorf("%w: %w", ErrNoCertificate, err)
	case err.Error() == p12NoKey:
		return fmt.Errorf("%w: %w", ErrNoKey, err)
	default:
		return fmt.Errorf("gabbi: decode PKCS#12: %w", err)
	}
}
