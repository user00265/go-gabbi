package gabbi

import (
	"crypto"
	"crypto/rand"
	"crypto/sha1" // TrustedQSL signs with SHA-1 (openssl_cert.cpp:2215).
	"errors"
	"fmt"
	"io"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
)

const (
	modulePath     = "github.com/user00265/go-gabbi"
	defaultVersion = "0.0.0"

	// tqslLibVersion is the tested upstream TrustedQSL version reported in
	// TQSL_IDENT ("Lib: V<version>"). Update this single constant when
	// verifying against a newer release; upstream tarballs come from
	// https://www.arrl.org/tqsl/tqsl-<version>.tar.gz.
	tqslLibVersion = "2.8.8"
)

// Ident names the program that wrote a GAbbI file. It fills the TQSL_IDENT
// record at the top of the output, formatting the program version with a
// leading "V" in .tq8 files and reporting the tested TrustedQSL library
// version (for example, Lib: V2.8.8).
//
// Program and Version must be printable ASCII (0x20 to 0x7E) without '<'
// or '>', so they cannot break the record. Otherwise [Sign], the first
// [Writer.WriteQSO] and [BuildRequest] return an error wrapping
// [ErrInvalidIdent].
//
// The .tq8 ident record, "<TQSL_IDENT:N>text\n", may be at most 511 bytes,
// what TrustedQSL's 512-byte buffer holds with its terminating NUL
// (tqslconvert.cpp:902, 916-917). [Sign] and the first [Writer.WriteQSO]
// reject a longer one with [ErrInvalidIdent] where TrustedQSL cuts it.
type Ident struct {
	// Program is the program name, such as "MyLogger". Empty means
	// "go-gabbi".
	Program string
	// Version is the program version, such as "1.4.2" (a leading "v" or
	// "V" is stripped). Empty uses this module's version from
	// [runtime/debug.ReadBuildInfo], falling back to "0.0.0" for
	// unreleased or devel builds.
	Version string
	// AllowDupes says whether QSOs already signed are signed again. It is
	// only reported in the ident; the Writer keeps no duplicate store.
	AllowDupes bool
}

func trimVersionPrefix(v string) string {
	if len(v) > 0 && (v[0] == 'v' || v[0] == 'V') {
		return v[1:]
	}
	return v
}

func moduleVersion(info *debug.BuildInfo) string {
	if info == nil {
		return defaultVersion
	}
	var raw string
	if info.Main.Path == modulePath {
		raw = info.Main.Version
	} else {
		for _, dep := range info.Deps {
			if dep != nil && dep.Path == modulePath {
				if dep.Replace != nil {
					raw = dep.Replace.Version
				} else {
					raw = dep.Version
				}
				break
			}
		}
	}
	if raw == "" || raw == "(devel)" {
		return defaultVersion
	}
	if v := trimVersionPrefix(raw); v != "" {
		return v
	}
	return defaultVersion
}

func defaultModuleVersion() string {
	info, _ := debug.ReadBuildInfo()
	return moduleVersion(info)
}

func resolveIdent(id Ident) (program, version string) {
	program = id.Program
	if program == "" {
		program = "go-gabbi"
	}
	version = trimVersionPrefix(id.Version)
	if version == "" {
		version = defaultModuleVersion()
	}
	return program, version
}

// checkIdent returns an error wrapping ErrInvalidIdent when id.Program or
// id.Version holds a byte outside 0x20 to 0x7E, or '<' or '>'.
func checkIdent(id Ident) error {
	for _, f := range [...]struct{ name, value string }{{"Program", id.Program}, {"Version", id.Version}} {
		for i := 0; i < len(f.value); i++ {
			if c := f.value[i]; c < 0x20 || c > 0x7E || c == '<' || c == '>' {
				return fmt.Errorf("%w: %s has byte 0x%02X at offset %d", ErrInvalidIdent, f.name, c, i)
			}
		}
	}
	return nil
}

// identRecordMax is what static char ident[512] in get_ident_rec holds
// (tqslconvert.cpp:902, 916-917): 511 bytes of record and the terminating NUL.
const identRecordMax = 511

// identRecordLen returns the length of the record "<TQSL_IDENT:N>text\n"
// for a text of n bytes.
func identRecordLen(n int) int {
	return len("<TQSL_IDENT:") + len(strconv.Itoa(n)) + len(">") + n + len("\n")
}

// identValue returns the value of the TQSL_IDENT record for id and the
// configuration version, as get_ident_rec builds it (tqslconvert.cpp:896-917)
// up to AllowDupes. The "Source: ... Writer: ..." tail TrustedQSL adds for
// ADIF and Cabrillo input is left out, as there is no source log.
func identValue(id Ident, cfg *Config) string {
	prog, ver := resolveIdent(id)
	major, minor := cfg.Version()
	return fmt.Sprintf("%s V%s Lib: V%s Config: V%d.%d AllowDupes: %t", prog, ver, tqslLibVersion, major, minor, id.AllowDupes)
}

// checkIdentRecord runs checkIdent and then returns an error wrapping
// ErrInvalidIdent when the .tq8 ident record for id would exceed
// identRecordMax bytes. Sign and the Writer call it before they write the
// record, so identRecord never has anything to cut.
func checkIdentRecord(id Ident, cfg *Config) error {
	if err := checkIdent(id); err != nil {
		return err
	}
	n := len(identValue(id, cfg))
	if identRecordLen(n) <= identRecordMax {
		return nil
	}
	largest := n
	for identRecordLen(largest) > identRecordMax {
		largest--
	}
	return fmt.Errorf("%w: ident text is %d bytes, at most %d fit in a %d-byte record",
		ErrInvalidIdent, n, largest, identRecordMax)
}

// identRecord returns the TQSL_IDENT record for id and the configuration
// version. Live LoTW upload accepts the "go-gabbi" program prefix. The ident
// must have passed checkIdentRecord.
//
// TrustedQSL builds the text in char temp[512] and the record in
// static char ident[512] with snprintf (tqslconvert.cpp:901-902, 914-917),
// so it cuts a longer one. go-gabbi rejects it instead.
func identRecord(id Ident, cfg *Config) string {
	text := identValue(id, cfg)
	return "<TQSL_IDENT:" + strconv.Itoa(len(text)) + ">" + text + "\n"
}

// maxSigLen is the largest signature TrustedQSL can hold: unsigned char
// sig[129] (location.cpp:3826) less one, the size an RSA-1024 key gives.
const maxSigLen = maxKeyBits / 8

// Writer streams signed GAbbI records, the uncompressed content of a .tq8
// file, to an io.Writer. Wrap the destination in a gzip.Writer to produce
// the .tq8 itself, and close it after the last QSO.
//
// The first QSO written is preceded by the TQSL_IDENT record. Before each
// tCONTACT the Writer emits what TrustedQSL's converter would
// (tqslconvert.cpp:1562-1580, 1806-1816):
//
//   - a tCERT the first time a credential's certificate is used, with the
//     next CERT_UID starting at 1, followed by a tSTATION;
//   - a tSTATION, with the next STATION_UID starting at 1 and the current
//     CERT_UID, whenever the station's fields differ from the last tSTATION
//     written.
//
// Returning to a certificate already written reuses its CERT_UID and does
// not by itself write a tSTATION. Certificates are told apart by their DER
// bytes, stations by their validated tSTATION fields. The station
// comparison stands in for TrustedQSL's MY_* "newstation" logic, which
// starts a new tSTATION when the ADIF log's MY_* fields change the
// location; here the caller passes the Station for every QSO.
//
// Every record is followed by a blank line, as apps/tqsl.cpp:2365-2369
// writes each one with "%s\n".
//
// A Writer is not safe for concurrent use.
type Writer struct {
	w   io.Writer
	cfg *Config
	id  Ident
	opt NormalizeOptions

	started     bool           // the ident has been written
	firstTaken  bool           // a QSO has passed readCheckQSO
	certUIDs    map[string]int // CERT_UID by certificate DER
	curCert     string         // DER of the certificate in use
	certUID     int            // CERT_UID of curCert
	stationUID  int            // last STATION_UID written
	lastStation []stationField // fields of the last tSTATION written
	stationOwed bool           // a tCERT was written without its tSTATION
	gen         uint64         // incremented on every commit
}

// NewWriter returns a Writer that signs QSOs with the rules of cfg,
// normalizes them with opt, and writes GAbbI records to w. A nil w or cfg
// is reported by the first WriteQSO.
func NewWriter(w io.Writer, cfg *Config, id Ident, opt NormalizeOptions) *Writer {
	return &Writer{w: w, cfg: cfg, id: id, opt: opt, certUIDs: map[string]int{}}
}

// WriteQSO signs q with credential c at station st and writes it, together
// with any ident, tCERT and tSTATION record it needs, in a single Write.
//
// c is first checked as [NewCredential] checks it, since a Credential may
// also be built as a literal. The per-QSO checks then run in this order:
//
//  1. q is normalized with [Config.NormalizeQSO]. The first QSO that has
//     no NUL byte, passes the ADIF length limits and has a year from 1 to
//     9999 gets no band inference (FirstRecord), even if it then fails, as
//     in TrustedQSL (tqslconvert.cpp:1210-1236). A FREQ-only first QSO
//     therefore fails with "Invalid BAND ()", and later ones are inferred.
//  2. st is validated with [Config.ValidateStation]; the error wraps
//     [ErrInvalidStation] and its Field names the station field. A
//     configuration fault found here is returned as it is, as described
//     below.
//  3. st.Call must equal the certificate callsign ignoring case, and st.DXCC
//     its DXCC entity (tqslconvert.cpp:571-599, 1590-1621); otherwise
//     [ErrCertMismatch].
//  4. The QSO's UTC date must fall within the certificate's QSO date range,
//     inclusive at both ends. A certificate without a QSO start or end date
//     signs nothing, as TrustedQSL skips it (tqslconvert.cpp:588-593). Both
//     give [ErrDateRange].
//  5. The sign data is built with [SignData] and signed with RSA PKCS#1
//     v1.5 over SHA-1. A signature longer than 128 bytes gives
//     [ErrUnsupportedKey].
//
// Per-QSO errors are a [*QSOError] with Index -1. A missing certificate or
// key gives an error wrapping [ErrNoCertificate] or [ErrNoKey]. An invalid
// [Ident] gives one wrapping [ErrInvalidIdent]. A nil Writer, configuration or
// io.Writer gives one wrapping [ErrConfig].
//
// A fault in the configuration found while validating the station also gives
// an error wrapping [ErrConfig], and WriteQSO returns it as it is, not inside
// a [*QSOError], because no QSO is to blame. The faults are a location page
// that names an undefined field, and a list field on a page the station
// reaches whose range is reversed (location.cpp:2229-2234, 2975-2976,
// 3233-3237; error texts 2187-2193, 2065-2070). The page fault is checked
// before the QSO is looked at, so it does not use the first-record slot of
// step 1; the range fault is found in step 2, after step 1, so it does.
//
// When any check fails, nothing is written, so the caller may skip the QSO
// and go on. When the underlying Write fails, the destination may hold
// part of the records and should be discarded. In both cases the Writer's
// state is unchanged except for the first-record slot of step 1: a QSO
// that passes the NUL, length and year checks uses it up, whether that QSO
// is then rejected, written, or its Write fails. TrustedQSL likewise
// returns the ident while that record is in hand and may then reject it.
// The ident itself is written with the first QSO that succeeds.
//
// This is stricter than tqsl. TrustedQSL writes the tCERT and tSTATION
// records as soon as its converter returns them (apps/tqsl.cpp:2338-2373),
// before it signs the QSO or checks it for duplicates, so a QSO rejected at
// that point leaves its tCERT and tSTATION in the file. The Sign function
// reproduces that; WriteQSO does not.
func (wr *Writer) WriteQSO(c Credential, st Station, q QSO) error {
	p, err := wr.prepareQSO(c, st, q, nil)
	if err != nil {
		return err
	}
	return wr.commit(p, true)
}

// pending is one prepared QSO. prepareQSO builds it and commit writes it. The
// exported-style fields are what the signing driver needs for its
// duplicate store between the two.
//
// The records are held in two parts, as TrustedQSL returns them one at a
// time: the preamble (the ident if it is the first record, then any tCERT
// and tSTATION) and the tCONTACT. commit always writes the preamble and
// applies its UID changes; the tCONTACT is optional.
type pending struct {
	// QSO is the normalized QSO.
	QSO QSO
	// SignData is the signed text, as in the SIGNDATA field. It is empty
	// when prepareQSO failed after the preamble.
	SignData string
	// Cert is the certificate that signed; with QSO and SignData it gives
	// DupeKey and LegacyDupeKey.
	Cert *Certificate
	// StationDetails is StationDetails of the station.
	StationDetails string

	valid    bool   // built by prepareQSO past the certificate checks
	gen      uint64 // Writer.gen when prepared
	preamble []byte // ident, tCERT and tSTATION records, each with "\n"
	contact  []byte // tCONTACT record with "\n"; nil if signing failed

	// State changes of the preamble.
	identWritten bool           // the preamble starts with the ident
	certKey      string         // certificate DER
	certUID      int            // CERT_UID in use after commit
	newCert      bool           // a tCERT is in the preamble
	stationUID   int            // STATION_UID in use after commit
	fields       []stationField // the station's tSTATION fields
	newStation   bool           // a tSTATION is in the preamble
	stationOwed  bool           // the tSTATION after a new tCERT was deferred
}

// prepareQSO runs every check of WriteQSO, signs q and builds the records,
// without writing anything. The only Writer state it changes is the
// first-record slot (takeFirstRecord). Sign passes its normalized QSO as q and
// the raw input as original. A direct WriteQSO call passes a nil original, and
// q is normalized here.
//
// When normalization or the station or certificate checks fail, it returns
// a zero pending and the error. When those pass but building the sign data
// or signing fails, it returns the error together with a pending whose
// preamble is valid and whose contact is nil, so the caller can still
// commit the preamble as TrustedQSL would have written it.
func (wr *Writer) prepareQSO(c Credential, st Station, q QSO, original *QSO) (pending, error) {
	if wr == nil {
		return pending{}, fmt.Errorf("%w: nil Writer", ErrConfig)
	}
	if wr.cfg == nil {
		return pending{}, fmt.Errorf("%w: Writer has no configuration", ErrConfig)
	}
	if err := wr.cfg.checkPages(); err != nil {
		return pending{}, err
	}
	if wr.w == nil {
		return pending{}, fmt.Errorf("%w: Writer has no io.Writer", ErrConfig)
	}
	if err := checkCredential(c.Cert, c.Signer); err != nil {
		return pending{}, err
	}
	if !wr.started {
		if err := checkIdentRecord(wr.id, wr.cfg); err != nil {
			return pending{}, err
		}
	}
	cert := c.Cert

	n := q
	if original == nil {
		if err := readCheckQSO(q); err != nil {
			return pending{}, err
		}
		opt := wr.opt
		opt.FirstRecord = wr.takeFirstRecord()
		var err error
		n, err = wr.cfg.NormalizeQSO(q, opt)
		if err != nil {
			return pending{}, err
		}
	}
	fields, _, err := wr.cfg.stationFields(st)
	if errors.Is(err, ErrConfig) {
		return pending{}, err
	}
	if err != nil {
		qe := &QSOError{Index: -1, Field: "STATION", Err: err}
		var se *stationError
		if errors.As(err, &se) {
			qe.Field = se.field
		}
		return pending{}, qe
	}
	if err := checkCert(cert, st, n); err != nil {
		return pending{}, err
	}
	details, err := StationDetails(wr.cfg, st)
	if err != nil {
		return pending{}, err
	}

	p := pending{
		QSO:            n,
		Cert:           cert,
		StationDetails: details,
		valid:          true,
		gen:            wr.gen,
		certKey:        string(cert.X509.Raw),
		certUID:        wr.certUID,
		stationUID:     wr.stationUID,
		fields:         fields,
	}
	var b strings.Builder
	if !wr.started {
		// tqslconvert.cpp:1228-1230.
		p.identWritten = true
		b.WriteString(identRecord(wr.id, wr.cfg) + "\n")
	}
	// tqsl_getConverterGABBI re-enters its mode mapping after returning
	// each tCERT or tSTATION record (tqslconvert.cpp:1408-1429,
	// 1562-1576, 1813-1816). Submode stays on its converter record.
	var submode string
	if original != nil {
		submode = asciiUpper(strings.Trim(original.Submode, cSpaces))
	}
	remap := func() error {
		if original == nil {
			return nil
		}
		if mode := wr.cfg.mapMode(n.Mode, submode); mode != "" {
			n.Mode = mode
		}
		if !wr.cfg.hasMode(n.Mode) {
			return qsoErr("MODE", "Invalid MODE ("+n.Mode+")")
		}
		return nil
	}
	needStation := wr.stationOwed
	if p.certKey != wr.curCert {
		// Switching certificates (tqslconvert.cpp:1562-1580).
		if uid, seen := wr.certUIDs[p.certKey]; seen {
			p.certUID = uid
		} else {
			p.newCert = true
			p.certUID = len(wr.certUIDs) + 1
			needStation = true
			b.WriteString(recCert(cert, p.certUID) + "\n")
			if err := remap(); err != nil {
				// need_station_rec stays set, so the tSTATION goes out
				// with the next QSO (tqslconvert.cpp:1573, 1813-1816).
				p.preamble = []byte(b.String())
				p.stationOwed = true
				return p, err
			}
		}
	}
	if needStation || !slices.Equal(fields, wr.lastStation) {
		// tqslconvert.cpp:1806-1816: loc_uid++ then get_station_rec.
		p.newStation = true
		p.stationUID++
		b.WriteString(recStation(fields, p.stationUID, p.certUID) + "\n")
	}
	p.preamble = []byte(b.String())
	if p.newStation {
		if err := remap(); err != nil {
			return p, err
		}
	}
	p.QSO = n

	// Signing happens in tqsl_getGABBItCONTACTData (tqslconvert.cpp:1820),
	// after the preamble records have been returned.
	sd, err := SignData(wr.cfg, st, n)
	if err != nil {
		return p, atIndex(-1, err)
	}
	sigName := signatureField(wr.cfg.Sigspec())
	digest := sha1.Sum([]byte(sd))
	sig, err := c.Signer.Sign(rand.Reader, digest[:], crypto.SHA1)
	if err != nil {
		return p, &QSOError{Index: -1, Field: sigName, Err: fmt.Errorf("gabbi: sign: %w", err)}
	}
	if len(sig) > maxSigLen {
		return p, &QSOError{Index: -1, Field: sigName, Err: fmt.Errorf("%w: %d-byte signature, TrustedQSL holds at most %d",
			ErrUnsupportedKey, len(sig), maxSigLen)}
	}
	p.SignData = sd
	p.contact = []byte(recContact(n, p.stationUID, sigName, sig, sd) + "\n")
	return p, nil
}

// checkCert is find_matching_cert (tqslconvert.cpp:571-599) for a single
// certificate, plus the callsign and DXCC checks of tqslconvert.cpp:1590-1621.
// q must be normalized.
func checkCert(cert *Certificate, st Station, q QSO) error {
	if !strings.EqualFold(st.Call, cert.Callsign) {
		return &QSOError{Index: -1, Field: "CALL", Err: ErrCertMismatch,
			Detail: fmt.Sprintf("station callsign %s does not match certificate callsign %s", st.Call, cert.Callsign)}
	}
	if st.DXCC != cert.DXCC {
		return &QSOError{Index: -1, Field: "DXCC", Err: ErrCertMismatch,
			Detail: fmt.Sprintf("station DXCC entity %d does not match certificate DXCC entity %d", st.DXCC, cert.DXCC)}
	}
	dateErr := func(detail string) error {
		return &QSOError{Index: -1, Field: "QSO_DATE", Err: ErrDateRange, Detail: detail}
	}
	if cert.QSONotBefore.IsZero() {
		return dateErr("certificate has no QSO start date")
	}
	if cert.QSONotAfter.IsZero() {
		return dateErr("certificate has no QSO end date")
	}
	d := DateOf(q.Time)
	if d.Compare(cert.QSONotBefore) < 0 || d.Compare(cert.QSONotAfter) > 0 {
		return dateErr(fmt.Sprintf("QSO date %s is outside the certificate's QSO dates %s to %s",
			d, cert.QSONotBefore, cert.QSONotAfter))
	}
	return nil
}

// commit writes the preamble of p and, when withContact is set, its
// tCONTACT, in one Write, then applies the preamble's state changes. With
// withContact false only the preamble is written, and no Write is made when
// it is empty. State changes only after a successful write. p must come
// from prepareQSO with no commit in between, and withContact needs a p
// prepared without error.
func (wr *Writer) commit(p pending, withContact bool) error {
	if wr == nil {
		return fmt.Errorf("%w: nil Writer", ErrConfig)
	}
	if !p.valid || p.gen != wr.gen {
		return errors.New("gabbi: stale or empty prepared QSO")
	}
	if withContact && p.contact == nil {
		return errors.New("gabbi: prepared QSO has no tCONTACT")
	}
	rec := p.preamble
	if withContact {
		rec = append(slices.Clip(p.preamble), p.contact...)
	}
	if err := wr.write(rec); err != nil {
		return err
	}
	if p.identWritten {
		wr.started = true
	}
	if p.newCert {
		wr.certUIDs[p.certKey] = p.certUID
	}
	wr.curCert = p.certKey
	wr.certUID = p.certUID
	if p.newStation {
		wr.stationUID = p.stationUID
		wr.lastStation = p.fields
	}
	wr.stationOwed = p.stationOwed
	wr.gen++
	return nil
}

// write writes rec in one Write. An empty rec is not written.
func (wr *Writer) write(rec []byte) error {
	if len(rec) == 0 {
		return nil
	}
	n, err := wr.w.Write(rec)
	if err == nil && n < len(rec) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("gabbi: write: %w", err)
	}
	return nil
}

// takeFirstRecord reports whether a QSO that has just passed readCheckQSO
// is the first to do so, and records that one has. TrustedQSL returns the
// ident while that record is in hand, and the record then skips band
// inference whether or not it is signed (tqslconvert.cpp:1210-1236).
func (wr *Writer) takeFirstRecord() bool {
	first := !wr.firstTaken
	wr.firstTaken = true
	return first
}

// writeIdent writes the TQSL_IDENT record unless it has been written. Sign
// calls it for the QSO that TrustedQSL would be reading when it returns the
// ident (tqslconvert.cpp:1228-1229), even if that QSO then fails.
func (wr *Writer) writeIdent() error {
	if wr.started {
		return nil
	}
	if err := wr.write([]byte(identRecord(wr.id, wr.cfg) + "\n")); err != nil {
		return err
	}
	wr.started = true
	wr.gen++
	return nil
}
