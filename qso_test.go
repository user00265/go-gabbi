package gabbi

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Line numbers in comments refer to TrustedQSL's src/tqslconvert.cpp at HEAD
// 9b30153, and to testdata/config-11.35.xml, which is TrustedQSL's
// src/config.xml.

// baseQSO is a valid 20M CW contact.
func baseQSO() QSO {
	return QSO{
		Call: "W1AW",
		Band: "20M", // config.xml:165
		Mode: "CW",  // config.xml:13,7621
		Time: time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC),
	}
}

// TestNormalizeQSOMatchesTrustedQSL normalizes every input QSO of the cases
// that exercise normalization and compares each field TrustedQSL writes with
// the matching tCONTACT of the fixture. TrustedQSL signs every QSO of these
// cases. A field the record leaves out is empty. The first QSO of the run is
// normalized with FirstRecord, as Sign does.
func TestNormalizeQSOMatchesTrustedQSL(t *testing.T) {
	for _, version := range fixtureVersions() {
		t.Run(version, func(t *testing.T) {
			for _, name := range []string{"bands", "modes", "sat", "calls"} {
				t.Run(name, func(t *testing.T) {
					c := loadTQ8Case(t, name)
					cfg := loadTestConfig(t, "config-11.35.xml")
					for n, run := range c.Runs {
						qsos := readADIFQSOs(t, run.ADIF)
						want := fixtureOutcomes(readEvents(t, version, name, n+1))
						if len(want) != len(qsos) {
							t.Fatalf("run %d: %d QSOs, %d TrustedQSL outcomes", n+1, len(qsos), len(want))
						}
						recs := parseGAbbI(t, readTestdata(t, fmt.Sprintf("tq8/%s/%s.%d.gabbi", version, name, n+1)))
						for i, q := range qsos {
							if want[i].Outcome != Signed {
								t.Fatalf("run %d QSO %d: TrustedQSL outcome %v, want Signed", n+1, i, want[i].Outcome)
							}
							got, err := cfg.NormalizeQSO(q, NormalizeOptions{FirstRecord: i == 0})
							if err != nil {
								t.Errorf("run %d QSO %d (%+v): %v", n+1, i, q, err)
								continue
							}
							rec := recs[want[i].Record]
							for _, f := range []struct{ field, got string }{
								{"CALL", got.Call}, {"BAND", got.Band}, {"BAND_RX", got.BandRX},
								{"FREQ", got.Freq}, {"FREQ_RX", got.FreqRX}, {"MODE", got.Mode},
								{"PROP_MODE", got.PropMode}, {"SAT_NAME", got.SatName},
								{"QSO_DATE", got.Time.Format("2006-01-02")},
								{"QSO_TIME", got.Time.Format("15:04:05Z")},
							} {
								if w := fieldVal(rec, f.field); f.got != w {
									t.Errorf("run %d QSO %d (%+v): %s = %q, TrustedQSL %q", n+1, i, q, f.field, f.got, w)
								}
							}
						}
					}
				})
			}
		})
	}
}

func TestNormalizeQSORejectsNUL(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, tc := range []struct {
		name string
		set  func(*QSO)
	}{
		{"CALL", func(q *QSO) { q.Call = "W1AW\x00X" }},
		{"FREQ", func(q *QSO) { q.Freq = "14.0\x00" }},
		{"SAT_NAME", func(q *QSO) { q.SatName = "AO-7\x00" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := baseQSO()
			tc.set(&q)
			_, err := cfg.NormalizeQSO(q, NormalizeOptions{SkipCallCheck: true})
			wantQSOError(t, err, tc.name, "")
		})
	}
}

// wantQSOError checks that err is a *QSOError for field with Index -1,
// wrapping ErrInvalidQSO, and, when detail is not empty, with that Detail.
func wantQSOError(t *testing.T, err error, field, detail string) {
	t.Helper()
	var qe *QSOError
	if !errors.As(err, &qe) {
		t.Fatalf("err = %v, want *QSOError", err)
	}
	if !errors.Is(err, ErrInvalidQSO) {
		t.Errorf("err = %v, does not wrap ErrInvalidQSO", err)
	}
	if qe.Index != -1 {
		t.Errorf("Index = %d, want -1", qe.Index)
	}
	if qe.Field != field {
		t.Errorf("Field = %q, want %q (err %v)", qe.Field, field, err)
	}
	if detail != "" && qe.Detail != detail {
		t.Errorf("Detail = %q, want %q", qe.Detail, detail)
	}
}

func TestNormalizeQSOCallChars(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	// The call is uppercased (tqslconvert.cpp:978,1391), then checked by
	// checkCallSign (tqslconvert.cpp:2234-2281).
	for _, tc := range []struct {
		in, want string
	}{
		{"w1aw", "W1AW"},
		{"W1AW/P", "W1AW/P"},
		{"1A0KM", "1A0KM"}, // 1A is allowed (tqslconvert.cpp:2255)
	} {
		t.Run(tc.in, func(t *testing.T) {
			q := baseQSO()
			q.Call = tc.in
			got, err := cfg.NormalizeQSO(q, NormalizeOptions{})
			if err != nil {
				t.Fatalf("NormalizeQSO: %v", err)
			}
			if got.Call != tc.want {
				t.Errorf("Call = %q, want %q", got.Call, tc.want)
			}
		})
	}
	for _, tc := range []struct {
		in, why string
	}{
		{"1B1AA", "1x other than 1A/1M/1S (tqslconvert.cpp:2255)"},
		{"QA1AA", "starts with Q (tqslconvert.cpp:2250)"},
		{"0A1AA", "starts with 0 (tqslconvert.cpp:2250)"},
		{"W1AW/", "trailing / (tqslconvert.cpp:2275-2276)"},
		{"/W1AW", "leading / (tqslconvert.cpp:2275-2276)"},
		{"W1//AW", "empty segment (tqslconvert.cpp:2275-2276)"},
		{"AB", "no digit (tqslconvert.cpp:2243-2244)"},
		{"WAW", "no digit (tqslconvert.cpp:2243-2244)"},
		{"W1", "shorter than 3 (tqslconvert.cpp:2265-2266)"},
		{"W1AW#", "bad character (tqslconvert.cpp:2237-2238)"},
		{"WÄ1AW", "non-ASCII (tqslconvert.cpp:2237-2238)"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			q := baseQSO()
			q.Call = tc.in
			_, err := cfg.NormalizeQSO(q, NormalizeOptions{})
			// Message: tqslconvert.cpp:1395.
			wantQSOError(t, err, "CALL", "Invalid amateur CALL ("+asciiUpper(tc.in)+")")
		})
	}
	t.Run("skip", func(t *testing.T) {
		// The BadCalls pref skips the check (tqslconvert.cpp:1392).
		q := baseQSO()
		q.Call = "w1aw/"
		got, err := cfg.NormalizeQSO(q, NormalizeOptions{SkipCallCheck: true})
		if err != nil {
			t.Fatalf("NormalizeQSO: %v", err)
		}
		if got.Call != "W1AW/" {
			t.Errorf("Call = %q, want W1AW/", got.Call)
		}
	})
}

func TestNormalizeQSOMissing(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, tc := range []struct {
		name   string
		edit   func(*QSO)
		field  string
		detail string
	}{
		// tqslconvert.cpp:1343-1365.
		{"call", func(q *QSO) { q.Call = "" }, "CALL", "Invalid contact - QSO does not specify a Callsign"},
		// Deliberate deviation: TQSL counts a present but whitespace-only
		// CALL as set (tqslconvert.cpp:977-980) and rejects it later in
		// checkCallSign; NormalizeQSO treats it as unset.
		{"blank call", func(q *QSO) { q.Call = " " }, "CALL", "Invalid contact - QSO does not specify a Callsign"},
		{"band", func(q *QSO) { q.Band = "" }, "BAND", "Invalid contact - QSO does not specify a band or frequency"},
		{"mode", func(q *QSO) { q.Mode = ""; q.Submode = "FT4" }, "MODE", "Invalid contact - QSO does not specify a mode"},
		{"date", func(q *QSO) { q.Time = time.Time{} }, "QSO_DATE", "Invalid contact - QSO does not specify a date"},
		// tqsl_isDateValid allows years 1-9999 (tqsllib.cpp:777-797);
		// tqsl_initDate fails with "Invalid date format" (tqsllib.cpp:105).
		{"year", func(q *QSO) { q.Time = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) }, "QSO_DATE", "Invalid date format"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := baseQSO()
			tc.edit(&q)
			_, err := cfg.NormalizeQSO(q, NormalizeOptions{SkipCallCheck: true})
			wantQSOError(t, err, tc.field, tc.detail)
		})
	}
}

func TestNormalizeQSOLength(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	// Limits: tqsllib.h:48-60 via adif_qso_record_fields
	// (tqslconvert.cpp:274-284). The ADIF reader compares the declared
	// length, before trimming, and fails with "ADIF field %s data length
	// overflow" (adif.cpp:227-228,448-459).
	for _, tc := range []struct {
		field string
		max   int
		set   func(*QSO, string)
		// fill builds a value of length n that is valid at the limit.
		fill func(n int) string
	}{
		{"CALL", 20, func(q *QSO, v string) { q.Call = v }, func(n int) string { return "W1" + strings.Repeat("A", n-2) }},
		{"BAND", 6, func(q *QSO, v string) { q.Band = v }, func(n int) string { return strings.Repeat(" ", n-3) + "20M" }},
		{"MODE", 16, func(q *QSO, v string) { q.Mode = v }, func(n int) string { return strings.Repeat(" ", n-2) + "CW" }},
		{"SUBMODE", 16, func(q *QSO, v string) { q.Submode = v }, func(n int) string { return strings.Repeat(" ", n-3) + "PCW" }},
		{"FREQ", 20, func(q *QSO, v string) { q.Freq = v }, func(n int) string { return "14.0" + strings.Repeat("0", n-4) }},
		{"FREQ_RX", 20, func(q *QSO, v string) { q.FreqRX = v }, func(n int) string { return "14.0" + strings.Repeat("0", n-4) }},
		{"BAND_RX", 6, func(q *QSO, v string) { q.BandRX = v }, func(n int) string { return strings.Repeat(" ", n-3) + "40M" }},
		{"SAT_NAME", 20, func(q *QSO, v string) { q.PropMode = "SAT"; q.SatName = v }, func(n int) string { return strings.Repeat(" ", n-4) + "AO-7" }},
		{"PROP_MODE", 20, func(q *QSO, v string) { q.PropMode = v }, func(n int) string { return strings.Repeat(" ", n-3) + "EME" }},
	} {
		t.Run(tc.field, func(t *testing.T) {
			q := baseQSO()
			tc.set(&q, tc.fill(tc.max))
			if _, err := cfg.NormalizeQSO(q, NormalizeOptions{}); err != nil {
				t.Fatalf("at limit %d: %v", tc.max, err)
			}
			q = baseQSO()
			tc.set(&q, tc.fill(tc.max+1))
			_, err := cfg.NormalizeQSO(q, NormalizeOptions{})
			wantQSOError(t, err, tc.field, "ADIF field "+tc.field+" data length overflow")
		})
	}
	t.Run("padding", func(t *testing.T) {
		// "W1AW" padded to 21 bytes trims to a valid call, but TQSL
		// rejects the declared length first (adif.cpp:448-459).
		q := baseQSO()
		q.Call = "W1AW" + strings.Repeat(" ", 17)
		_, err := cfg.NormalizeQSO(q, NormalizeOptions{})
		wantQSOError(t, err, "CALL", "ADIF field CALL data length overflow")
	})
}

func TestNormalizeQSOBand(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, tc := range []struct {
		name                string
		band, freq          string
		wantBand, wantFreq  string
		bandRX, freqRX      string
		wantBandRX, wantFRX string
		errField, errDetail string
	}{
		{
			// Inferred from FREQ (tqslconvert.cpp:1233-1234); 20M is
			// 14000-14350 kHz (config.xml:165).
			name: "infer", freq: "14.074", wantBand: "20M", wantFreq: "14.074",
		},
		{
			// Uppercased (tqslconvert.cpp:1401).
			name: "lower", band: "20m", wantBand: "20M",
		},
		{
			// 7.074 is 40M (config.xml:173), so FREQ is dropped
			// (tqslconvert.cpp:1452-1456).
			name: "outside", band: "20M", freq: "7.074", wantBand: "20M", wantFreq: "",
		},
		{
			// SUBMM (config.xml:184) keeps any FREQ
			// (tqslconvert.cpp:1452).
			name: "submm", band: "SUBMM", freq: "7.074", wantBand: "SUBMM", wantFreq: "7.074",
		},
		{
			// Not in <bands> (tqslconvert.cpp:1438-1443).
			name: "unknown", band: "99M", errField: "BAND", errDetail: "Invalid BAND (99M)",
		},
		{
			// A FREQ that infers no band leaves BAND empty, which is not
			// in <bands> (tqslconvert.cpp:1233-1234,1438-1443).
			name: "no band for freq", freq: "1", errField: "BAND", errDetail: "Invalid BAND ()",
		},
		{
			// RX band inferred (tqslconvert.cpp:1235-1236), RX freq kept.
			name: "rx infer", band: "20M", freqRX: "7.1",
			wantBand: "20M", wantBandRX: "40M", wantFRX: "7.1",
		},
		{
			// RX freq outside RX band dropped (tqslconvert.cpp:1457-1460).
			name: "rx outside", band: "20M", bandRX: "40m", freqRX: "14.1",
			wantBand: "20M", wantBandRX: "40M", wantFRX: "",
		},
		{
			// Without BAND_RX the RX freq is kept (tqslconvert.cpp:1457).
			name: "rx no band", band: "20M", freqRX: "1",
			wantBand: "20M", wantBandRX: "", wantFRX: "1",
		},
		{
			// tqslconvert.cpp:1445-1450.
			name: "rx unknown", band: "20M", bandRX: "99M",
			errField: "BAND_RX", errDetail: "Invalid RX BAND (99M)",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := baseQSO()
			q.Band, q.Freq, q.BandRX, q.FreqRX = tc.band, tc.freq, tc.bandRX, tc.freqRX
			got, err := cfg.NormalizeQSO(q, NormalizeOptions{})
			if tc.errField != "" {
				wantQSOError(t, err, tc.errField, tc.errDetail)
				return
			}
			if err != nil {
				t.Fatalf("NormalizeQSO: %v", err)
			}
			if got.Band != tc.wantBand || got.Freq != tc.wantFreq {
				t.Errorf("Band, Freq = %q, %q, want %q, %q", got.Band, got.Freq, tc.wantBand, tc.wantFreq)
			}
			if got.BandRX != tc.wantBandRX || got.FreqRX != tc.wantFRX {
				t.Errorf("BandRX, FreqRX = %q, %q, want %q, %q", got.BandRX, got.FreqRX, tc.wantBandRX, tc.wantFRX)
			}
		})
	}
}

func TestNormalizeQSOFreqFix(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	// fix_freq drops every '.' after the first (tqslconvert.cpp:233-250);
	// a FREQ whose atof is 0 is cleared (tqslconvert.cpp:991-999).
	for _, tc := range []struct{ in, want string }{
		{"14.074.5", "14.0745"},
		{"0", ""},
		{"0.0", ""},
		{" 14.074 ", "14.074"},
	} {
		t.Run(tc.in, func(t *testing.T) {
			q := baseQSO()
			q.Band = "" // inferred from the fixed FREQ
			q.Freq = tc.in
			q.FreqRX = tc.in
			got, err := cfg.NormalizeQSO(q, NormalizeOptions{})
			if tc.want == "" {
				// No band can be inferred from an empty FREQ.
				wantQSOError(t, err, "BAND", "Invalid BAND ()")
				q.Band = "20M"
				got, err = cfg.NormalizeQSO(q, NormalizeOptions{})
			}
			if err != nil {
				t.Fatalf("NormalizeQSO: %v", err)
			}
			if got.Freq != tc.want {
				t.Errorf("Freq = %q, want %q", got.Freq, tc.want)
			}
			if got.FreqRX != tc.want {
				t.Errorf("FreqRX = %q, want %q", got.FreqRX, tc.want)
			}
		})
	}
}

// TestNormalizeQSOFreqGrammar: after fix_freq, FREQ and FREQ_RX must be an
// ADIF Number (ADIF 3.1.6, Data Types, Number: "a sequence of one or more
// Digits representing a decimal number, optionally preceded by a minus sign
// (ASCII 45) and optionally including a single decimal point (ASCII 46)").
// This is stricter than tqsl, which can sign such text as it is, except that a
// value whose atof is 0 is cleared (tqslconvert.cpp:994-995) and never reaches
// the check.
func TestNormalizeQSOFreqGrammar(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	// Each value goes in FREQ under BAND 20M, where a FREQ outside 20M is
	// cleared (tqslconvert.cpp:1452-1456), and in FREQ_RX with no BAND_RX,
	// where BAND_RX is inferred and the value kept unless it reads as 0
	// (tqslconvert.cpp:994-995, 1235-1236, 1457-1460).
	for _, tc := range []struct {
		in               string
		bad              bool
		wantFreq, wantRX string
	}{
		{in: "14.074", wantFreq: "14.074", wantRX: "14.074"},
		{in: "14.", wantFreq: "14.", wantRX: "14."},
		{in: ".5", wantFreq: "", wantRX: ".5"},
		{in: "5.", wantFreq: "", wantRX: "5."},
		{in: "14.074.5", wantFreq: "14.0745", wantRX: "14.0745"},
		{in: "-14.074", wantFreq: "", wantRX: "-14.074"},
		{in: "0", wantFreq: "", wantRX: ""},
		{in: "-0.0", wantFreq: "", wantRX: ""},
		{in: "", wantFreq: "", wantRX: ""},
		{in: ".", wantFreq: "", wantRX: ""},
		{in: "-", wantFreq: "", wantRX: ""},
		{in: "abc", wantFreq: "", wantRX: ""},
		{in: "0e5", wantFreq: "", wantRX: ""},
		{in: "0x0", wantFreq: "", wantRX: ""},
		{in: "1e3", bad: true},
		{in: "1.4e1", bad: true},
		{in: "14.074MHz", bad: true},
		{in: "0x1A", bad: true},
		{in: "inf", bad: true},
		{in: "14,074", bad: true},
		{in: "+14.074", bad: true},
		{in: "14.074abc", bad: true},
		{in: "14 074", bad: true},
	} {
		t.Run(tc.in, func(t *testing.T) {
			q := baseQSO()
			q.Band = "20M"
			q.Freq = tc.in
			got, err := cfg.NormalizeQSO(q, NormalizeOptions{})
			if tc.bad {
				wantQSOError(t, err, "FREQ", "Invalid FREQ ("+tc.in+"): not an ADIF Number")
			} else if err != nil {
				t.Fatalf("FREQ: %v", err)
			} else if got.Freq != tc.wantFreq {
				t.Errorf("Freq = %q, want %q", got.Freq, tc.wantFreq)
			}

			q.Freq, q.FreqRX = "", tc.in
			got, err = cfg.NormalizeQSO(q, NormalizeOptions{})
			if tc.bad {
				wantQSOError(t, err, "FREQ_RX", "Invalid FREQ_RX ("+tc.in+"): not an ADIF Number")
			} else if err != nil {
				t.Fatalf("FREQ_RX: %v", err)
			} else if got.FreqRX != tc.wantRX {
				t.Errorf("FreqRX = %q, want %q", got.FreqRX, tc.wantRX)
			}
		})
	}
}

// TestNormalizeQSOFreqZeroIsCleared: TrustedQSL runs fix_freq on FREQ and
// FREQ_RX and clears the field when atof of the result is 0, so the QSO goes
// on with its BAND (tqslconvert.cpp:991-999). Text with a non-zero numeric
// prefix that is not an ADIF Number would be signed as it is, and go-gabbi
// rejects it.
func TestNormalizeQSOFreqZeroIsCleared(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, in := range []string{".", "abc", "-"} {
		t.Run("cleared "+in, func(t *testing.T) {
			q := baseQSO()
			q.Band, q.BandRX, q.Freq, q.FreqRX = "20M", "20M", in, in
			got, err := cfg.NormalizeQSO(q, NormalizeOptions{})
			if err != nil {
				t.Fatalf("NormalizeQSO: %v", err)
			}
			if got.Freq != "" || got.FreqRX != "" || got.Band != "20M" || got.BandRX != "20M" {
				t.Errorf("Freq, FreqRX, Band, BandRX = %q, %q, %q, %q, want empty, empty, 20M, 20M", got.Freq, got.FreqRX, got.Band, got.BandRX)
			}
		})
	}
	for _, in := range []string{"+14.074", "14,074", "14.074MHz", "1.4e1"} {
		t.Run("error "+in, func(t *testing.T) {
			for _, field := range []string{"FREQ", "FREQ_RX"} {
				q := baseQSO()
				q.Band, q.BandRX = "20M", "20M"
				if field == "FREQ" {
					q.Freq = in
				} else {
					q.FreqRX = in
				}
				_, err := cfg.NormalizeQSO(q, NormalizeOptions{})
				wantQSOError(t, err, field, "Invalid "+field+" ("+in+"): not an ADIF Number")
			}
		})
	}
	// TrustedQSL counts a present FREQ as a band before it clears it
	// (tqslconvert.cpp:991-995). A QSO with only such a FREQ is not
	// missing a band or frequency (1349-1353); it has no band to infer
	// (1233-1234) and fails the band check (1438-1444). The fixture case
	// freq-nonband shows "Invalid BAND ()" for FREQ ".", "0" and "abc",
	// in the middle of a file and as its first QSO.
	// TestSignPolicyMatchesTrustedQSL compares go-gabbi's text with it.
	t.Run("no band", func(t *testing.T) {
		for _, first := range []bool{false, true} {
			q := baseQSO()
			q.Band, q.Freq = "", "."
			_, err := cfg.NormalizeQSO(q, NormalizeOptions{FirstRecord: first})
			wantQSOError(t, err, "BAND", "Invalid BAND ()")
		}
	})
}

func TestNormalizeQSOMode(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	// The lookup tries MODE%SUBMODE, SUBMODE, then MODE
	// (tqslconvert.cpp:1409-1429); the result must be a <mode>
	// (tqslconvert.cpp:1431-1437).
	for _, tc := range []struct {
		mode, sub, want string
	}{
		{"MFSK", "FT4", "FT4"}, // config.xml:67,7631
		{"mfsk", "ft4", "FT4"}, // uppercased (tqslconvert.cpp:1403-1404)
		{"SSB", "USB", "SSB"},  // config.xml:139,7667
		{"CW", "", "CW"},       // config.xml:13,7621
	} {
		t.Run(tc.mode+"/"+tc.sub, func(t *testing.T) {
			q := baseQSO()
			q.Mode, q.Submode = tc.mode, tc.sub
			got, err := cfg.NormalizeQSO(q, NormalizeOptions{})
			if err != nil {
				t.Fatalf("NormalizeQSO: %v", err)
			}
			if got.Mode != tc.want || got.Submode != "" {
				t.Errorf("Mode, Submode = %q, %q, want %q, \"\"", got.Mode, got.Submode, tc.want)
			}
		})
	}
	t.Run("FOO", func(t *testing.T) {
		q := baseQSO()
		q.Mode = "foo"
		_, err := cfg.NormalizeQSO(q, NormalizeOptions{})
		wantQSOError(t, err, "MODE", "Invalid MODE (FOO)")
	})
}

func TestNormalizeQSOSat(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	t.Run("ao-07", func(t *testing.T) {
		q := baseQSO()
		// Uppercased, and AO-07 becomes AO-7 (tqslconvert.cpp:1002-1011);
		// SAT is config.xml:7690, AO-7 is config.xml:7715.
		q.PropMode, q.SatName = "sat", "ao-07"
		got, err := cfg.NormalizeQSO(q, NormalizeOptions{})
		if err != nil {
			t.Fatalf("NormalizeQSO: %v", err)
		}
		if got.PropMode != "SAT" || got.SatName != "AO-7" {
			t.Errorf("PropMode, SatName = %q, %q, want SAT, AO-7", got.PropMode, got.SatName)
		}
	})
	for _, tc := range []struct {
		name, prop, sat, field, detail string
	}{
		// tqslconvert.cpp:1477-1483.
		{"no name", "SAT", "", "PROP_MODE", "PROP_MODE = 'SAT' but no SAT_NAME"},
		// tqslconvert.cpp:1484-1490.
		{"no sat", "", "AO-7", "SAT_NAME", "SAT_NAME set but PROP_MODE is not 'SAT'"},
		// Arsene is mixed case in config.xml:7722, and the check after
		// uppercasing is case-sensitive (tqslconvert.cpp:1469-1476).
		{"arsene", "SAT", "Arsene", "SAT_NAME", "Invalid SAT_NAME (ARSENE)"},
		// tqslconvert.cpp:1461-1468.
		{"bad prop", "XYZ", "", "PROP_MODE", "Invalid PROP_MODE (XYZ)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := baseQSO()
			q.PropMode, q.SatName = tc.prop, tc.sat
			_, err := cfg.NormalizeQSO(q, NormalizeOptions{})
			wantQSOError(t, err, tc.field, tc.detail)
		})
	}
}

func TestNormalizeQSOTimeUTC(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	chicago, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Skipf("no tzdata: %v", err)
	}
	q := baseQSO()
	// 2024-05-05 21:08:09.987654321 CDT is 2024-05-06 02:08:09 UTC.
	q.Time = time.Date(2024, 5, 5, 21, 8, 9, 987654321, chicago)
	got, err := cfg.NormalizeQSO(q, NormalizeOptions{})
	if err != nil {
		t.Fatalf("NormalizeQSO: %v", err)
	}
	want := time.Date(2024, 5, 6, 2, 8, 9, 0, time.UTC)
	if !got.Time.Equal(want) || got.Time.Location() != time.UTC {
		t.Errorf("Time = %v, want %v", got.Time, want)
	}
	// IgnoreSeconds zeroes the seconds (tqslconvert.cpp:1022-1023).
	got, err = cfg.NormalizeQSO(q, NormalizeOptions{IgnoreSeconds: true})
	if err != nil {
		t.Fatalf("NormalizeQSO: %v", err)
	}
	want = time.Date(2024, 5, 6, 2, 8, 0, 0, time.UTC)
	if !got.Time.Equal(want) || got.Time.Location() != time.UTC {
		t.Errorf("IgnoreSeconds: Time = %v, want %v", got.Time, want)
	}
}

func TestNormalizeQSOTrim(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	// Values are trimmed with isspace in the C locale
	// (tqslconvert.cpp:960-969): " \t\n\v\f\r" only.
	q := QSO{
		Call:     " \tw1aw\r\n",
		Band:     "\v20m\f",
		Mode:     " cw ",
		Freq:     "\t14.025 ",
		PropMode: " sat ",
		SatName:  " ao-07\n",
		Time:     baseQSO().Time,
	}
	got, err := cfg.NormalizeQSO(q, NormalizeOptions{})
	if err != nil {
		t.Fatalf("NormalizeQSO: %v", err)
	}
	want := QSO{Call: "W1AW", Band: "20M", Mode: "CW", Freq: "14.025", PropMode: "SAT", SatName: "AO-7", Time: baseQSO().Time}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	// U+00A0 is not a C-locale space, so it stays and the call check
	// rejects it (tqslconvert.cpp:2237-2238).
	q = baseQSO()
	q.Call = "\u00a0W1AW"
	_, err = cfg.NormalizeQSO(q, NormalizeOptions{})
	wantQSOError(t, err, "CALL", "Invalid amateur CALL (\u00a0W1AW)")
	if strings.Trim("\u00a0x\u00a0", cSpaces) != "\u00a0x\u00a0" {
		t.Errorf("cSpaces trimmed U+00A0")
	}
	if strings.Trim(" \t\n\v\f\rx \t\n\v\f\r", cSpaces) != "x" {
		t.Errorf("cSpaces did not trim C spaces")
	}
}

func TestNormalizeQSODoesNotModifyInput(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	q := baseQSO()
	q.Call, q.Submode = "w1aw", "x"
	orig := q
	if _, err := cfg.NormalizeQSO(q, NormalizeOptions{}); err != nil {
		t.Fatalf("NormalizeQSO: %v", err)
	}
	if q != orig {
		t.Errorf("input changed: %+v", q)
	}
}

// TestNormalizeQSOJunk gives the verdict of NormalizeQSO on junk and
// borderline QSOs. Each row cites the TrustedQSL lines that decide it. A row
// whose comment says "differs" is a place where go-gabbi deliberately gives
// another verdict than TrustedQSL, and the row pins go-gabbi's. Rows covered
// elsewhere are not repeated: BAND 99M, MODE FOO, a NUL in CALL, a 21-byte
// FREQ, SAT_NAME Arsene, year 10000 and a mode map entry for VARA.
func TestNormalizeQSOJunk(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	// An all-blank value goes through TrustedQSL's trim loop
	// (tqslconvert.cpp:960-968), which reads one byte before the value's
	// buffer. The blank rows assume it stops there.
	for _, tc := range []struct {
		name string
		edit func(*QSO)
		opt  NormalizeOptions
		// want is the expected error as field and detail. When it is empty
		// the QSO must normalize, and check returns what is wrong with it.
		field, detail string
		check         func(QSO) string
	}{
		// checkCallSign (tqslconvert.cpp:2234-2281): length under 3 is
		// rejected at 2265-2266.
		{name: "call 1A", edit: func(q *QSO) { q.Call = "1A" }, field: "CALL", detail: "Invalid amateur CALL (1A)"},
		{name: "call A1", edit: func(q *QSO) { q.Call = "A1" }, field: "CALL", detail: "Invalid amateur CALL (A1)"},
		// A lone 1 holds no letter (tqslconvert.cpp:2239-2241).
		{name: "call 1", edit: func(q *QSO) { q.Call = "1" }, field: "CALL", detail: "Invalid amateur CALL (1)"},
		// Characters outside A-Z, 0-9 and '/' (tqslconvert.cpp:2237-2238).
		// The testdata/tq8 junk case has W1AW-1 too.
		{name: "call hyphen", edit: func(q *QSO) { q.Call = "W1AW-1" }, field: "CALL", detail: "Invalid amateur CALL (W1AW-1)"},
		{name: "call inner tab", edit: func(q *QSO) { q.Call = "W1\tAW" }, field: "CALL", detail: "Invalid amateur CALL (W1\tAW)"},
		{name: "call DEL", edit: func(q *QSO) { q.Call = "W1AW\x7f" }, field: "CALL", detail: "Invalid amateur CALL (W1AW\x7f)"},
		// The BadCalls preference skips the check (tqslconvert.cpp:1391-1392),
		// so any other byte is kept.
		{
			name: "call 0xff, check skipped", edit: func(q *QSO) { q.Call = "W1AW\xff" }, opt: NormalizeOptions{SkipCallCheck: true},
			check: func(q QSO) string {
				if q.Call != "W1AW\xff" {
					return fmt.Sprintf("Call = %q, want W1AW\\xff", q.Call)
				}
				return ""
			},
		},
		{
			name: "call control byte, check skipped", edit: func(q *QSO) { q.Call = "W1\x01AW" }, opt: NormalizeOptions{SkipCallCheck: true},
			check: func(q QSO) string {
				if q.Call != "W1\x01AW" {
					return fmt.Sprintf("Call = %q, want W1\\x01AW", q.Call)
				}
				return ""
			},
		},
		// The ADIF reader counts bytes (adif.cpp:448-459): 11 times a
		// two-byte letter is 22.
		{name: "call 22 bytes", edit: func(q *QSO) { q.Call = strings.Repeat("Ä", 11) }, field: "CALL", detail: "ADIF field CALL data length overflow"},
		// Differs: a blank MODE with a SUBMODE that maps is signed by
		// TrustedQSL (tqslconvert.cpp:984-987, 1418-1429), as FT4. A QSO
		// cannot tell blank from absent, which TrustedQSL rejects
		// (tqslconvert.cpp:1355-1360).
		{name: "blank mode with submode", edit: func(q *QSO) { q.Mode, q.Submode = " ", "FT4" }, field: "MODE", detail: "Invalid contact - QSO does not specify a mode"},
		// Differs in the message only. TrustedQSL fails a blank BAND and
		// FREQ with "Invalid BAND ()" (fixture case freq-nonband);
		// go-gabbi treats a value that trims to empty as absent
		// (precheckQSO). Both reject the QSO. The steps are in the
		// tq8MessageDifferences entry in tq8_golden_test.go.
		{name: "blank band and freq", edit: func(q *QSO) { q.Band, q.Freq = " ", " " }, field: "BAND", detail: "Invalid contact - QSO does not specify a band or frequency"},
		// tqslconvert.cpp:1477-1483.
		{name: "sat with blank name", edit: func(q *QSO) { q.PropMode, q.SatName = "SAT", " " }, field: "PROP_MODE", detail: "PROP_MODE = 'SAT' but no SAT_NAME"},
		// tqslconvert.cpp:1484-1490.
		{name: "blank prop mode with sat name", edit: func(q *QSO) { q.PropMode, q.SatName = " ", "AO-7" }, field: "SAT_NAME", detail: "SAT_NAME set but PROP_MODE is not 'SAT'"},
		// Only the exact AO-07 is rewritten (tqslconvert.cpp:1004-1008);
		// AO-007 is not a satellite (tqslconvert.cpp:1469-1476).
		{name: "sat AO-007", edit: func(q *QSO) { q.PropMode, q.SatName = "SAT", "AO-007" }, field: "SAT_NAME", detail: "Invalid SAT_NAME (AO-007)"},
		// tqsl_initDate takes years 1 to 9999 (tqsllib.cpp:988-989).
		{name: "year 0", edit: func(q *QSO) { q.Time = time.Date(0, 6, 1, 0, 0, 0, 0, time.UTC) }, field: "QSO_DATE", detail: "Invalid date format"},
		// The converter has no floor or ceiling on the year inside 1 to
		// 9999 (tqsllib.cpp:988-989).
		{
			name: "year 1900", edit: func(q *QSO) { q.Time = time.Date(1900, 6, 1, 12, 0, 0, 0, time.UTC) },
			check: func(q QSO) string {
				if q.Time.Year() != 1900 {
					return fmt.Sprintf("Time = %v, want the year 1900", q.Time)
				}
				return ""
			},
		},
		{
			name: "year 2100", edit: func(q *QSO) { q.Time = time.Date(2100, 6, 1, 12, 0, 0, 0, time.UTC) },
			check: func(q QSO) string {
				if q.Time.Year() != 2100 {
					return fmt.Sprintf("Time = %v, want the year 2100", q.Time)
				}
				return ""
			},
		},
		// The converter keeps the satellite names and drops their dates
		// (tqslconvert.cpp:177-185). AO-3 flew in 1965 (config.xml:7710).
		{
			name: "satellite outside its dates", edit: func(q *QSO) { q.PropMode, q.SatName = "SAT", "AO-3" },
			check: func(q QSO) string {
				if q.SatName != "AO-3" || q.PropMode != "SAT" {
					return fmt.Sprintf("PropMode, SatName = %q, %q, want SAT, AO-3", q.PropMode, q.SatName)
				}
				return ""
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := baseQSO()
			tc.edit(&q)
			got, err := cfg.NormalizeQSO(q, tc.opt)
			if tc.field != "" {
				wantQSOError(t, err, tc.field, tc.detail)
				return
			}
			if err != nil {
				t.Fatalf("NormalizeQSO: %v", err)
			}
			if msg := tc.check(got); msg != "" {
				t.Error(msg)
			}
		})
	}
}

func FuzzNormalizeQSO(f *testing.F) {
	cfg := loadTestConfig(f, "config-11.35.xml")
	f.Add("w1aw", "", "", "MFSK", "FT4", "14.074", "", "", "", int64(1714979289), false, false)
	f.Add("W1AW/P", "20m", "40M", "SSB", "USB", "14.2.5", "7.1", "sat", "ao-07", int64(0), true, false)
	f.Add("1A0KM", "SUBMM", "", "CW", "", "7.074", "", "", "", int64(-1), false, true)
	f.Add(" q ", "", "", "", "", "0", "0.0", "XYZ", "Arsene", int64(253402300800), true, true)
	f.Fuzz(func(t *testing.T, call, band, bandRX, mode, sub, freq, freqRX, prop, sat string, unix int64, ignoreSecs, skipCall bool) {
		q := QSO{Call: call, Band: band, BandRX: bandRX, Mode: mode, Submode: sub,
			Freq: freq, FreqRX: freqRX, PropMode: prop, SatName: sat, Time: time.Unix(unix, 0)}
		opt := NormalizeOptions{IgnoreSeconds: ignoreSecs, SkipCallCheck: skipCall}
		n1, err := cfg.NormalizeQSO(q, opt)
		if err != nil {
			var qe *QSOError
			if !errors.As(err, &qe) || !errors.Is(err, ErrInvalidQSO) || qe.Index != -1 || qe.Field == "" {
				t.Fatalf("bad error %#v", err)
			}
			return
		}
		if n1.Submode != "" || n1.Time.Location() != time.UTC {
			t.Fatalf("normalized QSO has unconsumed submode or non-UTC time: %+v", n1)
		}
	})
}
