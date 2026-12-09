package gabbi

import (
	"bytes"
	"crypto/x509"
	"errors"
	"math/big"
	"regexp"
	"strings"
	"testing"
	"time"
)

// Line numbers in comments refer to TrustedQSL at commit 9b30153 (2.8.8):
// https://sourceforge.net/p/trustedqsl/tqsl/ci/9b301538a7b8b2766917ef23d344840686138e1f/tree/
// Config line numbers refer to testdata/config-11.35.xml (TrustedQSL's src/config.xml).

// workedQSO is the QSO of knowledge.md §2.4, already normalized.
func workedQSO() QSO {
	return QSO{
		Call: "W1AW",
		Band: "20M",
		Mode: "SSB",
		Freq: "14.250",
		Time: time.Date(2026, 11, 1, 15, 30, 0, 0, time.UTC),
	}
}

func TestSignDataWorkedExample(t *testing.T) {
	for _, name := range testConfigs {
		t.Run(name, func(t *testing.T) {
			cfg := loadTestConfig(t, name)
			got, err := SignData(cfg, usStation(), workedQSO())
			if err != nil {
				t.Fatalf("SignData: %v", err)
			}
			// Station part in sigspec tSTATION order (config.xml:7830-7847):
			// CQZ "4", GRIDSQUARE "EM10DH", ITUZ "7", US_COUNTY "Travis",
			// US_STATE "TX" (location.cpp:859-886). Contact part in tCONTACT
			// order (config.xml:7818-7829): BAND, CALL, FREQ, MODE, QSO_DATE
			// "%04d-%02d-%02d", QSO_TIME "%02d:%02d:%02dZ"
			// (location.cpp:3776-3825). Then string_toupper
			// (location.cpp:3829).
			const want = "4EM10DH7TRAVISTX20MW1AW14.250SSB2026-11-0115:30:00Z"
			if got != want {
				t.Errorf("SignData =\n %q\nwant\n %q", got, want)
			}
		})
	}
}

func TestSignDataOptionalOrder(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	q := workedQSO()
	q.BandRX = "2M"
	q.FreqRX = "145.9"
	q.PropMode = "SAT"
	q.SatName = "AO-7"
	got, err := SignData(cfg, usStation(), q)
	if err != nil {
		t.Fatalf("SignData: %v", err)
	}
	// tCONTACT order BAND BAND_RX CALL FREQ FREQ_RX MODE PROP_MODE QSO_DATE
	// QSO_TIME SAT_NAME (config.xml:7819-7828).
	const want = "4EM10DH7TRAVISTX" + "20M2MW1AW14.250145.9SSBSAT2026-11-0115:30:00ZAO-7"
	if got != want {
		t.Errorf("SignData =\n %q\nwant\n %q", got, want)
	}
}

func TestSignDataASCIIUpper(t *testing.T) {
	// Give Travis County a non-ASCII spelling (config.xml:6126).
	x := replaceOnce(t, readTestdata(t, "config-11.35.xml"),
		`<enum value="Travis">Travis</enum>`, `<enum value="Travisé">Travisé</enum>`)
	cfg, err := ParseConfig(bytes.NewReader(x))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	st := usStation()
	st.Fields["US_COUNTY"] = "Travisé"
	got, err := SignData(cfg, st, workedQSO())
	if err != nil {
		t.Fatalf("SignData: %v", err)
	}
	// string_toupper is toupper per byte (location.cpp:403-406). glibc
	// leaves bytes >= 0x80 alone in the C and UTF-8 locales; the edited
	// config lets a non-ASCII value in, which a shipped one cannot.
	const want = "4EM10DH7TRAVISéTX20MW1AW14.250SSB2026-11-0115:30:00Z"
	if got != want {
		t.Errorf("SignData =\n %q\nwant\n %q", got, want)
	}
}

func TestSignDataTrimsValues(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	q := workedQSO()
	q.Freq = " 14.250\t"
	got, err := SignData(cfg, usStation(), q)
	if err != nil {
		t.Fatalf("SignData: %v", err)
	}
	// Contact values are trimmed before they are appended
	// (location.cpp:3820-3821).
	const want = "4EM10DH7TRAVISTX20MW1AW14.250SSB2026-11-0115:30:00Z"
	if got != want {
		t.Errorf("SignData = %q, want %q", got, want)
	}
}

func TestSignDataTimeUTC(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	q := workedQSO()
	q.Time = q.Time.In(time.FixedZone("CST", -6*3600))
	got, err := SignData(cfg, usStation(), q)
	if err != nil {
		t.Fatalf("SignData: %v", err)
	}
	// QSO_DATE and QSO_TIME are UTC (knowledge.md §4); the format is from
	// tqsl_convertDateToText and tqsl_convertTimeToText
	// (location.cpp:3797-3802).
	if !strings.HasSuffix(got, "2026-11-0115:30:00Z") {
		t.Errorf("SignData = %q, want the UTC date and time", got)
	}
}

func TestSignDataRequiredContactField(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, tt := range []struct {
		field string
		edit  func(*QSO)
	}{
		{"BAND", func(q *QSO) { q.Band = "" }},
		{"CALL", func(q *QSO) { q.Call = "" }},
		{"MODE", func(q *QSO) { q.Mode = "" }},
		{"QSO_DATE", func(q *QSO) { q.Time = time.Time{} }},
	} {
		t.Run(tt.field, func(t *testing.T) {
			q := workedQSO()
			tt.edit(&q)
			_, err := SignData(cfg, usStation(), q)
			// location.cpp:3810-3818: a required field with an empty value
			// fails with this text.
			var qe *QSOError
			if !errors.As(err, &qe) || !errors.Is(err, ErrInvalidQSO) {
				t.Fatalf("err = %v, want *QSOError wrapping ErrInvalidQSO", err)
			}
			wantDetail := tt.field + " field required by signature specification not found"
			if qe.Index != -1 || qe.Field != tt.field || qe.Detail != wantDetail {
				t.Errorf("err = %+v, want Index -1, Field %s, Detail %q", qe, tt.field, wantDetail)
			}
		})
	}
}

func TestSignDataBlankRequiredContactField(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	q := workedQSO()
	q.Call = " \t"
	got, err := SignData(cfg, usStation(), q)
	// The required check looks at the raw value (value[0] == 0,
	// location.cpp:3810) and the trim comes after (3821), so a blank
	// required value passes and adds nothing. NormalizeQSO never produces
	// one.
	if err != nil {
		t.Fatalf("SignData: %v", err)
	}
	if want := "4EM10DH7TRAVISTX20M14.250SSB2026-11-0115:30:00Z"; got != want {
		t.Errorf("SignData = %q, want %q", got, want)
	}
}

func TestSignDataUnknownContactField(t *testing.T) {
	// A tCONTACT field tqsl does not know. Sigspec sorts fields by name
	// (xml.cpp:156-158), so it lands last.
	x := regexp.MustCompile(`version="2.0">\s*<tCONTACT>`).ReplaceAll(
		readTestdata(t, "config-11.35.xml"), []byte(`version="2.0"><tCONTACT><ZZZ_UNKNOWN />`))
	cfg, err := ParseConfig(bytes.NewReader(x))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	_, err = SignData(cfg, usStation(), workedQSO())
	// location.cpp:3803-3808.
	if !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "Unknown field in signing specification: ZZZ_UNKNOWN") {
		t.Errorf("err = %v, want ErrConfig with the unknown field message", err)
	}
}

func TestSignDataRequiredStationField(t *testing.T) {
	// No tSTATION field is required in LOTW 2.0 (config.xml:7830-7847), so
	// mark one.
	x := replaceOnce(t, readTestdata(t, "config-11.35.xml"), `<AU_STATE />`, `<AU_STATE required="1" />`)
	cfg, err := ParseConfig(bytes.NewReader(x))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	_, err = SignData(cfg, usStation(), workedQSO())
	// location.cpp:862-877 names the sigspec in this message.
	if !errors.Is(err, ErrInvalidStation) ||
		!strings.Contains(err.Error(), "AU_STATE field required by LOTW V2.0 signature specification not found") {
		t.Errorf("err = %v, want ErrInvalidStation with the required field message", err)
	}
}

func TestSignDataInvalidStation(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	st := usStation()
	st.Call = ""
	if _, err := SignData(cfg, st, workedQSO()); !errors.Is(err, ErrInvalidStation) {
		t.Errorf("err = %v, want ErrInvalidStation", err)
	}
}

func TestQSODetailsNotUppercased(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	// qso_details gets the trimmed values without string_toupper
	// (location.cpp:3822; the uppercase is only applied to rec_sign_data at
	// 3829).
	if got, want := QSODetails(cfg, workedQSO()), "20MW1AW14.250SSB2026-11-0115:30:00Z"; got != want {
		t.Errorf("QSODetails = %q, want %q", got, want)
	}
	// A normalized QSO is already uppercase, so prove the case is kept
	// with a lowercase value.
	q := workedQSO()
	q.Call = "w1aw"
	if got, want := QSODetails(cfg, q), "20Mw1aw14.250SSB2026-11-0115:30:00Z"; got != want {
		t.Errorf("QSODetails = %q, want %q", got, want)
	}
}

func TestStationDetails(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	// "NAME: value" joined by ", " in tSTATION order, value not uppercased
	// (location.cpp:880-883).
	const want = "CQZ: 4, GRIDSQUARE: EM10DH, ITUZ: 7, US_COUNTY: Travis, US_STATE: TX"
	if got, err := StationDetails(cfg, usStation()); err != nil || got != want {
		t.Errorf("StationDetails = %q, %v, want %q", got, err, want)
	}
}

// TestStationDetailsTruncation uses the longest valid values: a four-grid
// list (27 bytes, config.xml:1316), an IOTA, the longest county (config.xml:5233)
// and park list (7070) of Nebraska, and both zones (NE is 07:04, config.xml:7481).
// The details are 144 bytes. TrustedQSL's result past 127 is undefined
// (tqslconvert.cpp:1825-1828); go-gabbi cuts at 127.
func TestStationDetailsTruncation(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	st := Station{
		Call: "KF0TST", DXCC: 291,
		GridSquare: "AA00AA,AA00AA,AA00AA,AA00AA",
		IOTA:       "NA-001",
		ITUZ:       7, CQZ: 4,
		Fields: map[string]string{
			"US_STATE":  "NE",
			"US_COUNTY": "Scotts Bluff",
			"US_PARK":   "TR07,TR08,TR14,TR15,AA05",
		},
	}
	got, err := StationDetails(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	full := "CQZ: 4, GRIDSQUARE: AA00AA,AA00AA,AA00AA,AA00AA, IOTA: NA-001, ITUZ: 7, " +
		"US_COUNTY: Scotts Bluff, US_PARK: TR07,TR08,TR14,TR15,AA05, US_STATE: NE"
	if len(full) <= 127 {
		t.Fatalf("test input gives %d bytes, want more than 127", len(full))
	}
	if got != full[:127] {
		t.Errorf("StationDetails = %q (%d bytes), want %q", got, len(got), full[:127])
	}
}

func TestStationDetailsInvalidStation(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	st := usStation()
	st.DXCC = 0
	if got, err := StationDetails(cfg, st); got != "" || !errors.Is(err, ErrInvalidStation) {
		t.Errorf("StationDetails = %q, %v, want ErrInvalidStation", got, err)
	}
}

func TestDupeKey(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	c := &Certificate{Callsign: "KF0TST"}
	// snprintf("%s%s", conv->callsign, qso) (tqslconvert.cpp:1838-1839).
	if got, want := DupeKey(c, cfg, workedQSO()), "KF0TST20MW1AW14.250SSB2026-11-0115:30:00Z"; got != want {
		t.Errorf("DupeKey = %q, want %q", got, want)
	}
}

func TestDupeKeyTruncation(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	q := workedQSO()
	q.Call = strings.Repeat("W", 200)
	details := QSODetails(cfg, q)
	if len(details) < 200 {
		t.Fatalf("details are %d bytes, want at least 200", len(details))
	}
	c := &Certificate{Callsign: "KF0TST"}
	got := DupeKey(c, cfg, q)
	// qso is char[128] (tqslconvert.cpp:1826) and dupekey is char[128]
	// (tqslconvert.cpp:1838-1839): both hold at most 127 bytes.
	want := ("KF0TST" + details[:127])[:127]
	if got != want || len(got) != 127 {
		t.Errorf("DupeKey = %q (%d bytes), want %q", got, len(got), want)
	}
}

func certWithSerial(n *big.Int) *Certificate {
	return &Certificate{X509: &x509.Certificate{SerialNumber: n}}
}

func TestLegacyDupeKeySerial(t *testing.T) {
	// The serial is BN_bn2hex of the certificate serial
	// (openssl_cert.cpp:1840-1844). BN_bn2hex (OpenSSL crypto/bn/bn_conv.c,
	// and bn_print.c in 1.1.1) writes uppercase hex a byte at a time and
	// drops only leading zero bytes, so 0x0A0B is "0A0B", not "A0B". Zero
	// is "0" and a negative number gets a "-" prefix.
	for _, tt := range []struct {
		serial *big.Int
		want   string
	}{
		{big.NewInt(0x0A0B), "0A0B"},
		{big.NewInt(1117788), "110E5C"},
		{big.NewInt(0xABC), "0ABC"},
		{big.NewInt(0), "0"},
		{big.NewInt(-0x0A0B), "-0A0B"},
	} {
		t.Run(tt.want, func(t *testing.T) {
			if got := LegacyDupeKey(certWithSerial(tt.serial), "SIGN"); got != "SIGN"+tt.want {
				t.Errorf("LegacyDupeKey = %q, want %q", got, "SIGN"+tt.want)
			}
		})
	}
}

func TestLegacyDupeKeyTruncation(t *testing.T) {
	// signdata is char[1024] (tqslconvert.cpp:1194); strncat appends at most
	// sizeof(signdata) - strlen(signdata) - 1 bytes (tqslconvert.cpp:1835).
	c := certWithSerial(big.NewInt(1117788))
	sd := strings.Repeat("A", 1020)
	if got, want := LegacyDupeKey(c, sd), sd+"110"; got != want {
		t.Errorf("LegacyDupeKey is %d bytes, want %d", len(got), len(want))
	}
	// tqsl_getGABBItCONTACTData strncpy's at most 1024 bytes
	// (location.cpp:3898-3899), so longer sign data keeps 1023 bytes.
	sd = strings.Repeat("A", 2000)
	if got := LegacyDupeKey(c, sd); got != sd[:1023] {
		t.Errorf("LegacyDupeKey is %d bytes, want 1023", len(got))
	}
}

// TestNilConfigNoPanic: every function and method that takes a *Config
// returns an error or a zero value for a nil one instead of panicking.
func TestNilConfigNoPanic(t *testing.T) {
	var cfg *Config
	cred := newTestCredential(t)
	st, q := usStation(), workedQSO()
	if _, err := SignData(cfg, st, q); !errors.Is(err, ErrConfig) {
		t.Errorf("SignData: err = %v, want ErrConfig", err)
	}
	if got := QSODetails(cfg, q); got != "" {
		t.Errorf("QSODetails = %q, want empty", got)
	}
	if got, err := StationDetails(cfg, st); got != "" || !errors.Is(err, ErrConfig) {
		t.Errorf("StationDetails = %q, %v, want ErrConfig", got, err)
	}
	if got := DupeKey(cred.Cert, cfg, q); got != "" {
		t.Errorf("DupeKey = %q, want empty", got)
	}
	if _, err := cfg.NormalizeQSO(q, NormalizeOptions{}); !errors.Is(err, ErrConfig) {
		t.Errorf("NormalizeQSO: err = %v, want ErrConfig", err)
	}
	if err := cfg.ValidateStation(st); !errors.Is(err, ErrConfig) {
		t.Errorf("ValidateStation: err = %v, want ErrConfig", err)
	}
	if major, minor := cfg.Version(); major != 0 || minor != 0 {
		t.Errorf("Version = %d, %d, want 0, 0", major, minor)
	}
	if ss := cfg.Sigspec(); ss.Name != "" || ss.Station != nil || ss.Contact != nil {
		t.Errorf("Sigspec = %+v, want zero", ss)
	}
}

// TestSignDataTooLong: tqsl_adifMakeField writes SIGNDATA into char buf[256]
// (location.cpp:3844, 3894): "<SIGNDATA:NNN>" is 14 bytes and the copy
// includes a NUL (adif.cpp:600-604, 648), so 241 bytes fit and 242 do not.
// TrustedQSL ignores the failure; go-gabbi returns an error. A valid station
// and a normalized QSO stay far below the limit (at most about 190 bytes:
// the longest station values are 75 bytes and the longest QSO values 112),
// so this is a guard. The test reaches it through SignData, which does not
// normalize, with a CALL longer than the 20 bytes NormalizeQSO accepts.
func TestSignDataTooLong(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	base, err := SignData(cfg, usStation(), workedQSO())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		n    int
		ok   bool
	}{
		{"241 bytes", 241, true},
		{"242 bytes", 242, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := workedQSO()
			q.Call += strings.Repeat("W", tc.n-len(base))
			got, err := SignData(cfg, usStation(), q)
			if tc.ok {
				if err != nil || len(got) != tc.n {
					t.Fatalf("SignData = %d bytes, %v, want %d bytes", len(got), err, tc.n)
				}
				return
			}
			var qe *QSOError
			if !errors.Is(err, ErrInvalidQSO) || !errors.As(err, &qe) || qe.Field != "SIGNDATA" || qe.Index != -1 {
				t.Fatalf("SignData = %q, %v, want a QSOError for SIGNDATA wrapping ErrInvalidQSO", got, err)
			}
			if got != "" {
				t.Errorf("SignData returned %d bytes with the error", len(got))
			}
		})
	}
}
