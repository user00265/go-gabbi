package gabbi

import (
	"fmt"
	"strings"
	"time"
)

// QSO is one contact to sign. Field values use ADIF spelling: BAND "20M",
// MODE "MFSK" with SUBMODE "FT4", FREQ in MHz as text. Empty means unset.
type QSO struct {
	// Call is the worked station's callsign.
	Call string
	// Band and BandRX are ADIF band names. A missing band is inferred from
	// the matching frequency.
	Band, BandRX string
	// Mode and Submode are the ADIF mode and submode. They are mapped to
	// one GAbbI mode through the configuration's ADIF mode map, which
	// [Config.WithModeMap] extends. Mode must not be blank, even when
	// Submode is set. TrustedQSL signs a QSO whose MODE is present but
	// blank when its SUBMODE maps (tqslconvert.cpp:984-987, 1409-1429), but
	// a QSO value cannot tell a blank Mode from an absent one, and
	// TrustedQSL rejects an absent MODE (tqslconvert.cpp:1355-1360).
	Mode, Submode string
	// Freq and FreqRX are frequencies in MHz, such as "14.074".
	Freq, FreqRX string
	// PropMode is the ADIF propagation mode, such as "SAT".
	PropMode string
	// SatName is the satellite name, required when PropMode is "SAT".
	SatName string
	// Time is when the contact took place. Any time zone is accepted; it is
	// converted to UTC and truncated to the second.
	Time time.Time
}

// NormalizeOptions changes how [Config.NormalizeQSO] treats a QSO. They
// match TrustedQSL preferences, and change what gets signed.
type NormalizeOptions struct {
	// IgnoreSeconds sets the seconds of the QSO time to zero, like
	// TrustedQSL's "ignore seconds" preference.
	IgnoreSeconds bool
	// SkipCallCheck accepts any callsign, like TrustedQSL's "allow bad
	// callsigns" preference. Callsigns are still uppercased.
	SkipCallCheck bool
	// FirstRecord leaves a missing BAND and BAND_RX empty instead of
	// inferring them from FREQ and FREQ_RX, so such a QSO fails with
	// "Invalid BAND ()". TrustedQSL skips band inference for the record it
	// is reading when it returns the TQSL_IDENT record
	// (tqslconvert.cpp:1228-1236). [Sign] and [Writer] set FirstRecord for
	// each QSO and ignore the value passed to them, so their callers need
	// not set it.
	FirstRecord bool
}

// NormalizeQSO checks q and returns it in the form TrustedQSL signs, as its
// ADIF converter does (tqslconvert.cpp):
//
//   - A field longer than TrustedQSL's classic ADIF limit, counted before
//     trimming, is rejected: 20 bytes for CALL, FREQ, FREQ_RX, SAT_NAME and
//     PROP_MODE, 16 for MODE and SUBMODE, 6 for BAND and BAND_RX.
//     TrustedQSL checks them in its classic ADIF reader (adif.cpp:448-459)
//     and has none in its ADX reader (adif.cpp:348-355); they apply to every
//     QSO here.
//   - Text fields are trimmed of ASCII whitespace (C isspace only, so a
//     non-breaking space is kept) and CALL, BAND, BAND_RX, MODE, SUBMODE,
//     PROP_MODE and SAT_NAME are uppercased (ASCII only). SAT_NAME "AO-07"
//     becomes "AO-7".
//   - In FREQ and FREQ_RX every '.' after the first is dropped. A result
//     that C atof reads as 0 (".", "-", "abc", "0") is cleared, and the QSO
//     goes on with its band (tqslconvert.cpp:991-999). Any other result must
//     be an ADIF Number: an optional '-', digits and at most one '.', with
//     at least one digit ("14.074", "5." and ".5" all qualify).
//   - A missing BAND or BAND_RX is inferred from FREQ or FREQ_RX, unless
//     FirstRecord is set.
//   - The callsign must look like an amateur callsign, unless
//     SkipCallCheck is set.
//   - MODE and SUBMODE are mapped to one GAbbI mode, which must exist. The
//     result has an empty Submode.
//   - BAND and BAND_RX must be configured bands. A FREQ outside BAND is
//     cleared, except for SUBMM; the same goes for FREQ_RX when BAND_RX is
//     set.
//   - PROP_MODE and SAT_NAME must be configured, and SAT_NAME is required
//     with, and only with, PROP_MODE "SAT".
//   - Time is converted to UTC and truncated to the second.
//
// Deliberate deviations:
//
//   - A blank MODE is rejected even when SUBMODE would map to a mode
//     (see [QSO].Mode).
//   - A field that is empty after trimming counts as unset. In TrustedQSL a
//     present but whitespace-only field still counts as set
//     (tqslconvert.cpp:977-987) and fails a later check instead, so the
//     error message can differ. A blank BAND and FREQ is rejected by both,
//     with different text. TrustedQSL's trailing white-space strip has no
//     lower bound, so for an empty value, or one the leading strip emptied,
//     it reads the byte before the buffer (tqslconvert.cpp:966-968).
//   - The ADIF Number check on a FREQ or FREQ_RX that atof does not read as
//     0 (ADIF 3.1.6, Data Types, Number) is stricter than TrustedQSL. For
//     text that is not an ADIF Number, such as "+14.074" or "1e3",
//     TrustedQSL has three outcomes. With no BAND it infers one from the
//     text (tqslconvert.cpp:1233-1234), and the QSO fails with Invalid BAND
//     () when no band contains the value (1438-1443). With a BAND other than
//     SUBMM that differs from the inferred band, it clears the frequency and
//     signs the QSO without it (1452-1456). Otherwise it signs the text as
//     it is. FREQ_RX follows the same rules with BAND_RX, except that an
//     empty BAND_RX is allowed (1235-1236, 1445, 1457-1460), so a FREQ_RX
//     in no band is signed as it is. go-gabbi gives an error on the
//     frequency in every case (Detail "Invalid FREQ (...): not an ADIF
//     Number"), because the signed text and atof's reading of it can
//     disagree.
//   - NUL bytes in text fields are rejected, avoiding C string truncation.
//
// Errors are a [*QSOError] with Index -1 that wraps [ErrInvalidQSO]. Its
// Field is the GAbbI field name and its Detail is TrustedQSL's message.
// Reapplying NormalizeQSO can map a mode again if the configuration contains
// chained ADIF mappings; callers should normalize each QSO once.
// A nil Config gives an error wrapping [ErrConfig].
func (c *Config) NormalizeQSO(q QSO, opt NormalizeOptions) (QSO, error) {
	if c == nil {
		return QSO{}, fmt.Errorf("%w: nil Config", ErrConfig)
	}
	if err := precheckQSO(q); err != nil {
		return QSO{}, err
	}

	// Trim (tqslconvert.cpp:960-969) and uppercase (tqslconvert.cpp:978,
	// 986, 989, 1003, 1010, 1401-1404).
	n := QSO{
		Call:     asciiUpper(strings.Trim(q.Call, cSpaces)),
		Band:     asciiUpper(strings.Trim(q.Band, cSpaces)),
		BandRX:   asciiUpper(strings.Trim(q.BandRX, cSpaces)),
		Mode:     asciiUpper(strings.Trim(q.Mode, cSpaces)),
		Submode:  asciiUpper(strings.Trim(q.Submode, cSpaces)),
		PropMode: asciiUpper(strings.Trim(q.PropMode, cSpaces)),
		SatName:  asciiUpper(strings.Trim(q.SatName, cSpaces)),
	}
	var err error
	if n.Freq, err = normalizeFreq("FREQ", q.Freq); err != nil {
		return QSO{}, err
	}
	if n.FreqRX, err = normalizeFreq("FREQ_RX", q.FreqRX); err != nil {
		return QSO{}, err
	}
	// TLEs call it AO-07; LoTW wants AO-7 (tqslconvert.cpp:1004-1008).
	if n.SatName == "AO-07" {
		n.SatName = "AO-7"
	}

	n.Time = q.Time.UTC().Truncate(time.Second)
	if opt.IgnoreSeconds {
		// tqslconvert.cpp:1022-1023.
		n.Time = n.Time.Truncate(time.Minute)
	}

	// Infer missing bands (tqslconvert.cpp:1233-1236).
	if n.Band == "" && !opt.FirstRecord {
		n.Band = c.inferBand(n.Freq)
	}
	if n.BandRX == "" && !opt.FirstRecord {
		n.BandRX = c.inferBand(n.FreqRX)
	}

	// Callsign (tqslconvert.cpp:1391-1400).
	if !opt.SkipCallCheck && !checkCallSign(n.Call) {
		return QSO{}, qsoErr("CALL", "Invalid amateur CALL ("+n.Call+")")
	}

	// Mode (tqslconvert.cpp:1408-1437).
	if m := c.mapMode(n.Mode, n.Submode); m != "" {
		n.Mode = m
	}
	n.Submode = ""
	if !c.hasMode(n.Mode) {
		return QSO{}, qsoErr("MODE", "Invalid MODE ("+n.Mode+")")
	}

	// Bands (tqslconvert.cpp:1438-1451).
	if _, ok := c.band(n.Band); !ok {
		return QSO{}, qsoErr("BAND", "Invalid BAND ("+n.Band+")")
	}
	if n.BandRX != "" {
		if _, ok := c.band(n.BandRX); !ok {
			return QSO{}, qsoErr("BAND_RX", "Invalid RX BAND ("+n.BandRX+")")
		}
	}

	// A frequency outside its band is dropped (tqslconvert.cpp:1452-1460).
	if n.Freq != "" && n.Band != "SUBMM" && n.Band != c.inferBand(n.Freq) {
		n.Freq = ""
	}
	if n.FreqRX != "" && n.BandRX != "" && n.BandRX != "SUBMM" && n.BandRX != c.inferBand(n.FreqRX) {
		n.FreqRX = ""
	}

	// Propagation mode and satellite (tqslconvert.cpp:1461-1490).
	if n.PropMode != "" && !c.hasPropMode(n.PropMode) {
		return QSO{}, qsoErr("PROP_MODE", "Invalid PROP_MODE ("+n.PropMode+")")
	}
	if n.SatName != "" && !c.hasSatellite(n.SatName) {
		return QSO{}, qsoErr("SAT_NAME", "Invalid SAT_NAME ("+n.SatName+")")
	}
	if n.PropMode == "SAT" && n.SatName == "" {
		return QSO{}, qsoErr("PROP_MODE", "PROP_MODE = 'SAT' but no SAT_NAME")
	}
	if n.PropMode != "SAT" && n.SatName != "" {
		return QSO{}, qsoErr("SAT_NAME", "SAT_NAME set but PROP_MODE is not 'SAT'")
	}
	return n, nil
}

// precheckQSO runs the checks TrustedQSL makes before its date filter
// (tqslconvert.cpp:1374-1388): readCheckQSO, then the required fields
// (tqslconvert.cpp:1343-1371). A QSO that passes has a valid date, so the
// date filter can be applied to it before the remaining checks.
func precheckQSO(q QSO) error {
	if err := readCheckQSO(q); err != nil {
		return err
	}
	// FREQ counts as a band (tqslconvert.cpp:982,992), even one that reads
	// as 0.
	if strings.Trim(q.Call, cSpaces) == "" {
		return qsoErr("CALL", "Invalid contact - QSO does not specify a Callsign")
	}
	if strings.Trim(q.Band, cSpaces) == "" && strings.Trim(q.Freq, cSpaces) == "" {
		return qsoErr("BAND", "Invalid contact - QSO does not specify a band or frequency")
	}
	if strings.Trim(q.Mode, cSpaces) == "" {
		return qsoErr("MODE", "Invalid contact - QSO does not specify a mode")
	}
	if q.Time.IsZero() {
		return qsoErr("QSO_DATE", "Invalid contact - QSO does not specify a date")
	}
	return nil
}

// readCheckQSO runs the checks TrustedQSL makes while it reads a record,
// before its converter returns the TQSL_IDENT record
// (tqslconvert.cpp:1210-1229): the ADIF length limits, applied to the raw
// value before trimming (adif.cpp:448-459), and a date it cannot parse
// (tqslconvert.cpp:1012-1016, tqsllib.cpp:988-989). NUL bytes are rejected
// here too.
func readCheckQSO(q QSO) error {
	for _, f := range [...]struct {
		name, value string
	}{
		{"CALL", q.Call}, {"BAND", q.Band}, {"MODE", q.Mode}, {"SUBMODE", q.Submode},
		{"FREQ", q.Freq}, {"FREQ_RX", q.FreqRX}, {"BAND_RX", q.BandRX},
		{"SAT_NAME", q.SatName}, {"PROP_MODE", q.PropMode},
	} {
		if strings.ContainsRune(f.value, 0) {
			return qsoErr(f.name, "field contains NUL byte")
		}
		if len(f.value) > adifMaxLen(f.name) {
			return qsoErr(f.name, "ADIF field "+f.name+" data length overflow")
		}
	}
	// Year 1-9999 (tqsllib.cpp:988-989). Checked before truncating, so a
	// time just before year 1 cannot round into it. A zero Time is a
	// missing date, which precheckQSO reports.
	if y := q.Time.UTC().Year(); !q.Time.IsZero() && (y < 1 || y > 9999) {
		return qsoErr("QSO_DATE", "Invalid date format")
	}
	return nil
}

// adifMaxLen is the maximum data length, in bytes, TrustedQSL's ADIF reader
// accepts for a QSO field: adif_qso_record_fields (tqslconvert.cpp:268-285)
// with the limits from tqsllib.h:48-60.
func adifMaxLen(field string) int {
	switch field {
	case "CALL":
		return 20 // TQSL_CALLSIGN_MAX
	case "BAND", "BAND_RX":
		return 6 // TQSL_BAND_MAX
	case "MODE", "SUBMODE":
		return 16 // TQSL_MODE_MAX
	case "FREQ", "FREQ_RX":
		return 20 // TQSL_FREQ_MAX
	case "SAT_NAME":
		return 20 // TQSL_SATNAME_MAX
	case "PROP_MODE":
		return 20 // TQSL_PROPMODE_MAX
	}
	return 0
}

func qsoErr(field, detail string) error {
	return &QSOError{Index: -1, Field: field, Err: ErrInvalidQSO, Detail: detail}
}

// cSpaces holds the C-locale isspace characters, " \t\n\v\f\r", and nothing else.
const cSpaces = " \t\n\v\f\r"

// normalizeFreq normalizes the FREQ or FREQ_RX value raw, whose length
// precheckQSO has already checked: it trims it and applies fix_freq. A result
// whose atof is 0 is cleared, as TrustedQSL does (tqslconvert.cpp:994-995,
// 998-999). Any other result must be an ADIF Number. An empty value stays
// empty.
func normalizeFreq(field, raw string) (string, error) {
	s := fixFreq(strings.Trim(raw, cSpaces))
	if atof(s) == 0 {
		return "", nil
	}
	if !isADIFNumber(s) {
		return "", qsoErr(field, "Invalid "+field+" ("+strings.Trim(raw, cSpaces)+"): not an ADIF Number")
	}
	return s, nil
}

// fixFreq is fix_freq (tqslconvert.cpp:233-250), which drops every '.' after
// the first.
func fixFreq(s string) string {
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s = s[:i+1] + strings.ReplaceAll(s[i+1:], ".", "")
	}
	return s
}

// isADIFNumber reports whether s is an ADIF Number (ADIF 3.1.6, Data
// Types, Number): an optional '-', then digits with at most one '.', and
// at least one digit. "5.", ".5" and "-14.074" qualify; "", ".", "+5",
// "1e3", "0x1A", "inf" and "14,074" do not.
func isADIFNumber(s string) bool {
	s = strings.TrimPrefix(s, "-")
	digits, dots := 0, 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			digits++
		case c == '.':
			dots++
		default:
			return false
		}
	}
	return digits > 0 && dots <= 1
}

// checkCallSign is checkCallSign and hasValidCallSignChars
// (tqslconvert.cpp:2234-2281). The C7 and 4Y checks are compiled out there.
func checkCallSign(call string) bool {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	const digits = "0123456789"
	for i := 0; i < len(call); i++ {
		if !strings.ContainsRune(letters+digits+"/", rune(call[i])) {
			return false
		}
	}
	if !strings.ContainsAny(call, letters) || !strings.ContainsAny(call, digits) {
		return false
	}
	switch call[0] {
	case '0', 'Q':
		return false
	case '1':
		if len(call) < 2 || (call[1] != 'A' && call[1] != 'M' && call[1] != 'S') {
			return false
		}
	}
	if len(call) < 3 {
		return false
	}
	for _, seg := range strings.Split(call, "/") {
		if seg == "" {
			return false
		}
	}
	return true
}
