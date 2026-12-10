package gabbi

import (
	"crypto"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"strings"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// TQ6 is the content of a .tq6 file: the signed certificates LoTW sends
// back for a certificate request, and the form config.tq6 comes in.
type TQ6 struct {
	// Roots, CAs and Users hold the rootcert, cacert and usercert
	// elements, each in document order. Nothing in a .tq6 file is signed,
	// so none of them is verified here.
	Roots, CAs, Users []*x509.Certificate
	// Config is the <tqslconfig> element, or nil when the file has none.
	Config *Config
}

// ParseTQ6 reads a .tq6 file, plain or gzipped.
//
// The root element must be <tqsldata>. Its first <tqslcerts> child holds
// <rootcert>, <cacert> and <usercert> elements in any order, each holding
// PEM text. As in TrustedQSL, text before the PEM block is ignored and only
// the first CERTIFICATE block of an element is read. A file need not hold a
// user certificate: it may carry only CA certificates or a configuration.
//
// Every error wraps [ErrTQ6]. TrustedQSL skips a root or CA certificate it
// cannot read; ParseTQ6 returns an error instead, so a damaged file is never
// half imported. A certificate whose subject or issuer name OpenSSL cannot
// decode counts as unreadable, since PEM_read_bio_X509 fails on it
// (openssl_cert.cpp:424-430). A <tqslconfig> element is parsed as
// [ParseConfig] parses it, so its errors also wrap [ErrConfig] or
// [ErrConfigOutdated]. Input that decompresses to more than 4 MiB, or that
// nests elements more than 32 deep, is rejected.
//
// Two edge cases of OpenSSL's PEM reader are not reproduced. With
// PEM_FLAG_EAY_COMPATIBLE it strips trailing bytes that compare at most ' ' as
// char (pem_lib.c, sanitize_line), which includes every byte from 0x80 where
// char is signed (x86-64) and none where it is unsigned (arm64). ParseTQ6
// keeps such a byte, as an unsigned-char build does, so the line fails to
// decode. The other case is a first body line of 254 spaces followed by
// base64 text on the same line, with a shorter line later in the body.
// OpenSSL reads a line in pieces of at most 254 bytes, takes the spaces alone
// for the blank line that ends a header, and then fails on the short line
// (testdata/pem/openssl.txt). ParseTQ6 reads whole lines and does not
// reproduce those reads, so it sees no header and accepts the block.
func ParseTQ6(r io.Reader) (*TQ6, error) {
	src, err := openTQSLData(r)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrTQ6, err)
	}
	d := newXMLDecoder(src)
	if err := tq6Root(d); err != nil {
		return nil, err
	}

	t := &TQ6{}
	certsSeen := false
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, tq6Err(err)
		}
		if _, ok := tok.(xml.EndElement); ok {
			break // </tqsldata>
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		// TrustedQSL reads the first of each (location.cpp:4308, 4344).
		switch {
		case el.Name.Local == "tqslcerts" && !certsSeen:
			certsSeen = true
			err = t.decodeCerts(d)
		case el.Name.Local == "tqslconfig" && t.Config == nil:
			t.Config, err = decodeConfig(d, el)
			if err != nil {
				return nil, fmt.Errorf("%w: tqslconfig: %w", ErrTQ6, err)
			}
		default:
			err = d.Skip()
		}
		if err != nil {
			return nil, tq6Err(err)
		}
	}
	// Read to the end, so trailing garbage or a bad gzip checksum is an
	// error.
	for {
		if _, err := d.Token(); err != nil {
			if errors.Is(err, io.EOF) {
				return t, nil
			}
			return nil, tq6Err(err)
		}
	}
}

// tq6Root consumes tokens up to the root start element and checks that it
// is <tqsldata> (location.cpp:4302-4306).
func tq6Root(d *xml.Decoder) error {
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%w: no tqsldata element", ErrTQ6)
		}
		if err != nil {
			return tq6Err(err)
		}
		if el, ok := tok.(xml.StartElement); ok {
			if el.Name.Local != "tqsldata" {
				return fmt.Errorf("%w: root element is %s, not tqsldata", ErrTQ6, el.Name.Local)
			}
			return nil
		}
	}
}

// decodeCerts reads the children of <tqslcerts> up to its end element.
func (t *TQ6) decodeCerts(d *xml.Decoder) error {
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		if _, ok := tok.(xml.EndElement); ok {
			return nil // </tqslcerts>
		}
		el, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		var list *[]*x509.Certificate
		switch el.Name.Local {
		case "rootcert":
			list = &t.Roots
		case "cacert":
			list = &t.CAs
		case "usercert":
			list = &t.Users
		default:
			if err := d.Skip(); err != nil {
				return err
			}
			continue
		}
		var text xmlText
		if err := d.DecodeElement(&text, &el); err != nil {
			return err
		}
		c, err := firstPEMCert(text.Text)
		if err != nil {
			return fmt.Errorf("%s %d: %w", el.Name.Local, len(*list)+1, err)
		}
		*list = append(*list, c)
	}
}

// firstPEMCert parses the first certificate PEM block in s, as
// PEM_read_bio_X509 reads it (openssl_cert.cpp:424). OpenSSL reads PEM
// blocks in turn and skips any whose label is not CERTIFICATE or
// X509 CERTIFICATE (pem_lib.c: pem_bytes_read_bio_flags, check_pem). Text
// outside blocks is ignored. A block that is malformed as PEM ends the
// search with an error, as does a certificate block with a header, whose
// DER does not parse, or whose names OpenSSL cannot decode.
func firstPEMCert(s string) (*x509.Certificate, error) {
	for n := 1; ; n++ {
		i := pemBeginLine(s)
		if i < 0 {
			return nil, errors.New("no PEM certificate")
		}
		s = s[i:]
		// Cut at the next BEGIN line, so pem.Decode cannot skip a
		// malformed block and return a later one.
		block, rest := s, ""
		if j := pemBeginLine(s[len(pemBegin):]); j >= 0 {
			block, rest = s[:len(pemBegin)+j], s[len(pemBegin)+j:]
		}
		header, err := pemHeader(block)
		if err != nil {
			return nil, fmt.Errorf("PEM block %d is malformed: %w", n, err)
		}
		b, _ := pem.Decode([]byte(block))
		if b == nil {
			return nil, fmt.Errorf("PEM block %d is malformed", n)
		}
		if b.Type == "CERTIFICATE" || b.Type == "X509 CERTIFICATE" {
			// PEM_get_EVP_CIPHER_INFO refuses any header but an
			// encryption one, and TrustedQSL passes no password.
			if header {
				return nil, fmt.Errorf("PEM block %d has a header", n)
			}
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, err
			}
			if err := checkNames(c); err != nil {
				return nil, err
			}
			return c, nil
		}
		s = rest
	}
}

// pemHeader reads the lines of block after its BEGIN line, up to the first
// END line, as get_header_and_data does (pem_lib.c, PEM_read_bio with
// PEM_FLAG_EAY_COMPATIBLE), and reports whether the block has a header. The
// lines before the first blank line are a header when a blank line follows
// or one of them holds ':'. Trailing bytes up to ' ' do not count, so a line
// of only white space is blank. After the blank line each line must be at
// most 64 characters and only the last may be shorter; a second blank line,
// or a block with no data lines, is an error. A block with no END line is
// left to pem.Decode. OpenSSL reads a line in pieces of at most 254 bytes,
// and pemHeader reads whole lines; the "254 spaces" row of
// testdata/pem/openssl.txt is where that makes a difference.
func pemHeader(block string) (bool, error) {
	const (
		maybeHeader = iota
		inHeader
		postHeader
	)
	state, before, after, short := maybeHeader, 0, 0, false
	_, body, _ := strings.Cut(block, "\n")
	for _, line := range strings.Split(body, "\n") {
		if state == maybeHeader && strings.Contains(line, ":") {
			state = inHeader
		}
		line = strings.TrimRightFunc(line, func(r rune) bool { return r <= ' ' })
		switch {
		case line == "":
			if state == postHeader {
				return false, errors.New("second blank line")
			}
			state = postHeader
			continue
		case strings.HasPrefix(line, "-----END "):
			if state == maybeHeader {
				after, before = before, 0
			}
			if after == 0 {
				return false, errors.New("no data")
			}
			return before > 0, nil
		case short:
			return false, errors.New("short line before the end")
		case state != postHeader:
			before++
		case len(line) > 64:
			return false, errors.New("line longer than 64 characters after the header")
		default:
			short = len(line) < 64
			after++
		}
	}
	return false, nil
}

// pemBegin opens a PEM encapsulation boundary line.
const pemBegin = "-----BEGIN "

// pemBeginLine finds the next complete BEGIN boundary. OpenSSL strips trailing
// whitespace before checking for the final five dashes (PEM_read_bio_X509,
// OpenSSL 3.6.5); incomplete lines and lines ending in other text are skipped.
func pemBeginLine(s string) int {
	for offset := 0; offset < len(s); {
		line, _, _ := strings.Cut(s[offset:], "\n")
		if strings.HasPrefix(line, pemBegin) &&
			strings.HasSuffix(strings.TrimRight(line[len(pemBegin):], " \t\r\v\f"), "-----") {
			return offset
		}
		offset += len(line) + 1
	}
	return -1
}

// tq6Err wraps a read, XML or certificate error in ErrTQ6.
func tq6Err(err error) error {
	if errors.Is(err, io.EOF) {
		err = io.ErrUnexpectedEOF
	}
	return fmt.Errorf("%w: %w", ErrTQ6, err)
}

// Pair finds the certificate in users whose public key is key's and returns
// the credential for it. TrustedQSL pairs a returned certificate with its
// pending key the same way, on the public key alone
// (tqsl_find_matching_key, openssl_cert.cpp:5162). Nil entries are skipped.
//
// A nil key gives an error wrapping [ErrNoKey], a key that is not RSA gives
// [ErrUnsupportedKey], and a key that matches none of users gives
// [ErrCertMismatch]. The matching certificate then goes
// through [ParseCertificate] and [NewCredential], so a certificate with no
// callsign gives [ErrNoCertificate] and a key TrustedQSL cannot sign with
// gives [ErrUnsupportedKey].
func Pair(users []*x509.Certificate, key crypto.Signer) (Credential, error) {
	pub, err := signerRSAPublic(key)
	if err != nil {
		return Credential{}, err
	}
	for _, u := range users {
		if u == nil || !pub.Equal(u.PublicKey) {
			continue
		}
		cert, err := ParseCertificate(u)
		if err != nil {
			return Credential{}, err
		}
		return NewCredential(cert, key)
	}
	return Credential{}, fmt.Errorf("%w: no certificate matches the key", ErrCertMismatch)
}

// ExportPKCS12 encodes c and the CA certificates in chain as a .p12 file
// that [LoadPKCS12] reads back. The password may be empty.
//
// The file uses go-pkcs12's Modern2023 encoder: an HMAC-SHA-256 MAC, AES-256
// PBES2 encryption, a shrouded key bag, and a localKeyID linking the key to
// the certificate. TrustedQSL needs the MAC and the shrouded key bag, and
// uses the localKeyID to find the key's certificate. Pass the ARRL CA chain:
// TrustedQSL verifies the certificate against it on import. Verified against
// TrustedQSL 2.8.7 and 2.8.8 for both empty and non-empty passwords.
//
// The key bag carries no other attributes. TrustedQSL's own export adds a
// friendly name, the callsign, QSO dates, DXCC entity and the tqslCRQ*
// request fields (openssl_cert.cpp:2660-2678), and its import copies them
// into the stored key (2973-3048, 3151-3155). For a key imported from this
// file those fields are empty, so TrustedQSL's renewal form gets no address
// from the stored key (apps/tqsl.cpp:7221-7244, openssl_cert.cpp:5179-5196)
// and falls back to the address it last saved in its own settings, if any
// (apps/crqwiz.cpp:679-682).
//
// c must pass the [NewCredential] checks, or the error wraps the sentinel
// NewCredential documents. The key must also be held in memory as an
// *rsa.PrivateKey; a key in a KMS or HSM cannot be exported and gives
// [ErrUnsupportedKey]. A nil certificate in chain gives [ErrNoCertificate].
func ExportPKCS12(c Credential, chain []*x509.Certificate, password string) ([]byte, error) {
	if err := checkCredential(c.Cert, c.Signer); err != nil {
		return nil, err
	}
	key, ok := c.Signer.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("%w: %T is not an exportable *rsa.PrivateKey", ErrUnsupportedKey, c.Signer)
	}
	// checkCredential only looks at the public half, so a key without its
	// private part gets this far.
	if err := key.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnsupportedKey, err)
	}
	for i, ca := range chain {
		if ca == nil {
			return nil, fmt.Errorf("%w: chain[%d] is nil", ErrNoCertificate, i)
		}
	}
	data, err := pkcs12.Modern2023.Encode(key, c.Cert.X509, chain, password)
	if err != nil {
		return nil, fmt.Errorf("gabbi: encode PKCS#12: %w", err)
	}
	return data, nil
}
