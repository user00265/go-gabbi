package gabbi

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"errors"
	"io"
	"maps"
	"math"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Line numbers in comments refer to testdata/config-11.35.xml, which is
// TrustedQSL's src/config.xml (sha256 5a0747d3...3538).

func gunzipTestdata(t testing.TB, name string) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(readTestdata(t, name)))
	if err != nil {
		t.Fatalf("gzip.NewReader(%s): %v", name, err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip %s: %v", name, err)
	}
	return b
}

func gzipBytes(t testing.TB, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// replaceOnce replaces exactly one occurrence of old in b and fails the test
// if old does not occur exactly once.
func replaceOnce(t testing.TB, b []byte, old, new string) []byte {
	t.Helper()
	if n := bytes.Count(b, []byte(old)); n != 1 {
		t.Fatalf("%q occurs %d times, want 1", old, n)
	}
	return bytes.Replace(b, []byte(old), []byte(new), 1)
}

// dropSection removes the first <name>...</name> element from b.
func dropSection(t testing.TB, b []byte, name string) []byte {
	t.Helper()
	open := []byte("<" + name + ">")
	end := []byte("</" + name + ">")
	i := bytes.Index(b, open)
	j := bytes.Index(b, end)
	if i < 0 || j < i {
		t.Fatalf("section %s not found", name)
	}
	out := slices.Clone(b[:i])
	return append(out, b[j+len(end):]...)
}

// minimalConfig is the smallest config ParseConfig accepts, with the given
// <sigspecs> body.
func minimalConfig(sigspecs string) string {
	return `<tqslconfig majorversion="11" minorversion="34">
<sigspecs>` + sigspecs + `</sigspecs>
<bands><band high="14350" low="14000" spectrum="HF">20M</band></bands>
<modes><mode group="CW">CW</mode></modes>
<adifmap><adifmode adif-mode="CW" mode="CW">CW</adifmode></adifmap>
<propmodes><propmode name="SAT">Satellite</propmode></propmodes>
<satellites><satellite name="AO-7" startDate="1974-11-15">AMSAT-OSCAR 7</satellite></satellites>
<dxcc><entity arrlId="291" deleted="0" valid="1945-11-15 00:00:00" zonemap="08:05">UNITED STATES OF AMERICA</entity></dxcc>
<locfields><field Id="CALL" flags="0" intype="2" label="Call Sign" len="20" type="C" /></locfields>
<locpages><page Id="1" follows="0"><pageField>CALL</pageField></page></locpages>
</tqslconfig>`
}

const minimalSigspec = `<sigspec name="LOTW" version="2.0"><tCONTACT><CALL required="1" /></tCONTACT><tSTATION><GRIDSQUARE /></tSTATION></sigspec>`

func TestParseConfigFormats(t *testing.T) {
	tests := []struct {
		name         string
		data         func(t *testing.T) []byte
		major, minor int
	}{
		{"gzip tq6", func(t *testing.T) []byte { return readTestdata(t, "config-11.34.tq6") }, 11, 34},
		{"tqsldata wrapper", func(t *testing.T) []byte { return gunzipTestdata(t, "config-11.34.tq6") }, 11, 34},
		{"bare tqslconfig", func(t *testing.T) []byte { return readTestdata(t, "config-11.35.xml") }, 11, 35},
		{"bare tqslconfig gzipped", func(t *testing.T) []byte { return gzipBytes(t, readTestdata(t, "config-11.35.xml")) }, 11, 35},
		{"minimal inline", func(*testing.T) []byte { return []byte(minimalConfig(minimalSigspec)) }, 11, 34},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := ParseConfig(bytes.NewReader(tt.data(t)))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			major, minor := cfg.Version()
			if major != tt.major || minor != tt.minor {
				t.Errorf("Version() = %d.%d, want %d.%d", major, minor, tt.major, tt.minor)
			}
		})
	}
}

func TestParseConfigOutOfOrderSectionsWithProlog(t *testing.T) {
	// TrustedQSL's XMLElementList indexes children by name (xml.h:31, lookup by name at 168-174).
	xml := `<?xml version="1.0"?><tqsldata><tqslconfig majorversion="11" minorversion="34">` +
		`<locpages><page Id="1" follows="0"><pageField>CALL</pageField></page></locpages>` +
		`<locfields><field Id="CALL" flags="0" intype="2" label="Call Sign" len="20" type="C" /></locfields>` +
		`<dxcc><entity arrlId="291" deleted="0" valid="1945-11-15 00:00:00" zonemap="08:05">UNITED STATES OF AMERICA</entity></dxcc>` +
		`<satellites><satellite name="AO-7" startDate="1974-11-15">AMSAT-OSCAR 7</satellite></satellites>` +
		`<propmodes><propmode name="SAT">Satellite</propmode></propmodes>` +
		`<adifmap><adifmode adif-mode="CW" mode="CW">CW</adifmode></adifmap>` +
		`<modes><mode group="CW">CW</mode></modes><bands><band high="14350" low="14000" spectrum="HF">20M</band></bands>` +
		`<sigspecs>` + minimalSigspec + `</sigspecs></tqslconfig></tqsldata>`
	cfg, err := ParseConfig(strings.NewReader(xml))
	if err != nil {
		t.Fatal(err)
	}
	if major, minor := cfg.Version(); major != 11 || minor != 34 {
		t.Fatalf("Version = %d.%d, want 11.34", major, minor)
	}
	if cfg.Sigspec().Name != "LOTW" || !cfg.hasMode("CW") {
		t.Fatal("out-of-order sections were not decoded")
	}
}

func TestParseConfigEquivalent(t *testing.T) {
	c34 := loadTestConfig(t, "config-11.34.tq6")
	c35 := loadTestConfig(t, "config-11.35.xml")

	if !reflect.DeepEqual(c34.Sigspec(), c35.Sigspec()) {
		t.Errorf("Sigspec differs:\n11.34 %+v\n11.35 %+v", c34.Sigspec(), c35.Sigspec())
	}

	p34, p35 := c34.pages(), c35.pages()
	if len(p34) != len(p35) {
		t.Fatalf("page count: 11.34 %d, 11.35 %d", len(p34), len(p35))
	}
	for i := range p34 {
		a, b := p34[i], p35[i]
		if a.id != b.id || a.follows != b.follows || a.dependsOn != b.dependsOn ||
			a.dependency != b.dependency || !slices.Equal(a.fields, b.fields) {
			t.Errorf("page %d differs:\n11.34 %+v\n11.35 %+v", i, a, b)
		}
	}

	ids := func(c *Config) []string {
		var out []string
		for id := range c.fields {
			out = append(out, id)
		}
		slices.Sort(out)
		return out
	}
	if a, b := ids(c34), ids(c35); !slices.Equal(a, b) {
		t.Errorf("locField ids differ:\n11.34 %v\n11.35 %v", a, b)
	}

	// testdata/CONFIGS.md: the two files differ only in one satellite and in
	// element order inside providers and sigspecs, so every table the parser
	// builds from the other sections is equal.
	tables := []struct {
		name string
		a, b any
	}{
		{"bands", c34.bands, c35.bands},
		{"modes", c34.modes, c35.modes},
		{"adifMap", c34.adifMap, c35.adifMap},
		{"propModes", c34.propModes, c35.propModes},
		{"entities", c34.entities, c35.entities},
		{"fields (with enums)", c34.fields, c35.fields},
	}
	for _, tt := range tables {
		if !reflect.DeepEqual(tt.a, tt.b) {
			t.Errorf("%s differ between 11.34 and 11.35", tt.name)
		}
	}
	if len(c34.bands) == 0 || len(c34.modes) == 0 || len(c34.adifMap) == 0 || len(c34.propModes) == 0 ||
		len(c34.entities) == 0 || len(c34.fields) == 0 {
		t.Error("a table is empty, so the comparison proves nothing")
	}

	// 11.35 adds the satellite RS95S (config.xml:7814) to what 11.34 holds.
	if !c35.hasSatellite("RS95S") {
		t.Error("11.35 hasSatellite(RS95S) = false, want true")
	}
	if c34.hasSatellite("RS95S") {
		t.Error("11.34 hasSatellite(RS95S) = true, want false")
	}
}

func TestParseConfigOutdated(t *testing.T) {
	x35 := readTestdata(t, "config-11.35.xml")

	t.Run("11.31 rejected", func(t *testing.T) {
		_, err := ParseConfig(bytes.NewReader(replaceOnce(t, x35, `minorversion="35"`, `minorversion="31"`)))
		if !errors.Is(err, ErrConfigOutdated) {
			t.Fatalf("err = %v, want ErrConfigOutdated", err)
		}
		for _, s := range []string{"11.31", "11.34", "config.tq6"} {
			if !strings.Contains(err.Error(), s) {
				t.Errorf("error %q does not contain %q", err, s)
			}
		}
	})

	t.Run("10.35 rejected", func(t *testing.T) {
		_, err := ParseConfig(bytes.NewReader(replaceOnce(t, x35, `majorversion="11"`, `majorversion="10"`)))
		if !errors.Is(err, ErrConfigOutdated) {
			t.Fatalf("err = %v, want ErrConfigOutdated", err)
		}
	})

	accepted := []struct {
		name         string
		data         func(t *testing.T) []byte
		major, minor int
	}{
		{"11.34 accepted", func(t *testing.T) []byte { return readTestdata(t, "config-11.34.tq6") }, 11, 34},
		{"11.99 accepted", func(t *testing.T) []byte {
			return replaceOnce(t, x35, `minorversion="35"`, `minorversion="99"`)
		}, 11, 99},
		{"12.0 accepted", func(t *testing.T) []byte {
			b := replaceOnce(t, x35, `majorversion="11"`, `majorversion="12"`)
			return replaceOnce(t, b, `minorversion="35"`, `minorversion="0"`)
		}, 12, 0},
	}
	for _, tt := range accepted {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := ParseConfig(bytes.NewReader(tt.data(t)))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			if major, minor := cfg.Version(); major != tt.major || minor != tt.minor {
				t.Errorf("Version() = %d.%d, want %d.%d", major, minor, tt.major, tt.minor)
			}
		})
	}
}

func TestParseConfigMissingVersion(t *testing.T) {
	x35 := readTestdata(t, "config-11.35.xml")
	tests := []struct {
		name string
		data []byte
	}{
		{"both", replaceOnce(t, x35, `<tqslconfig majorversion="11" minorversion="35">`, `<tqslconfig>`)},
		{"major", replaceOnce(t, x35, `majorversion="11" `, ``)},
		{"minor", replaceOnce(t, x35, ` minorversion="35"`, ``)},
		{"not a number", replaceOnce(t, x35, `minorversion="35"`, `minorversion="x"`)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseConfig(bytes.NewReader(tt.data))
			if !errors.Is(err, ErrConfig) {
				t.Fatalf("err = %v, want ErrConfig", err)
			}
			if errors.Is(err, ErrConfigOutdated) {
				t.Errorf("err = %v, must not be ErrConfigOutdated", err)
			}
		})
	}
}

func TestParseConfigVersionUsesDecimalPrefix(t *testing.T) {
	// TrustedQSL location.cpp:492-497 uses strtol(..., NULL, 10).
	base := readTestdata(t, "config-11.35.xml")
	for _, value := range []string{" 35", "+35", "35suffix"} {
		t.Run(value, func(t *testing.T) {
			data := replaceOnce(t, base, `minorversion="35"`, `minorversion="`+value+`"`)
			cfg, err := ParseConfig(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			if _, minor := cfg.Version(); minor != 35 {
				t.Fatalf("minor = %d, want 35", minor)
			}
		})
	}
}

func TestSigspecPicksNewest(t *testing.T) {
	// config.xml:7816-7848, sigspec LOTW 2.0.
	wantStation := strings.Fields("AU_STATE CA_PROVINCE CA_US_PARK CN_PROVINCE CQZ DX_US_PARK FI_KUNTA GRIDSQUARE IOTA ITUZ JA_CITY_GUN_KU JA_PREFECTURE RU_OBLAST US_COUNTY US_PARK US_STATE")
	wantContact := strings.Fields("BAND BAND_RX CALL FREQ FREQ_RX MODE PROP_MODE QSO_DATE QSO_TIME SAT_NAME")
	required := map[string]bool{"BAND": true, "CALL": true, "MODE": true, "QSO_DATE": true, "QSO_TIME": true}

	for _, name := range []string{"config-11.34.tq6", "config-11.35.xml"} {
		t.Run(name, func(t *testing.T) {
			ss := loadTestConfig(t, name).Sigspec()
			if ss.Name != "LOTW" || ss.Version != "2.0" {
				t.Errorf("sigspec = %s %s, want LOTW 2.0", ss.Name, ss.Version)
			}
			var station, contact []string
			for _, f := range ss.Station {
				station = append(station, f.Name)
				if f.Required {
					t.Errorf("tSTATION %s Required = true, want false", f.Name)
				}
			}
			for _, f := range ss.Contact {
				contact = append(contact, f.Name)
				if f.Required != required[f.Name] {
					t.Errorf("tCONTACT %s Required = %v, want %v", f.Name, f.Required, required[f.Name])
				}
			}
			if !slices.Equal(station, wantStation) {
				t.Errorf("Station = %v\nwant %v", station, wantStation)
			}
			if !slices.Equal(contact, wantContact) {
				t.Errorf("Contact = %v\nwant %v", contact, wantContact)
			}
		})
	}
}

func TestSigspecReturnsCopy(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	ss := cfg.Sigspec()
	ss.Station[0].Name = "CHANGED"
	ss.Contact[0].Required = false
	again := cfg.Sigspec()
	if again.Station[0].Name != "AU_STATE" || !again.Contact[0].Required {
		t.Errorf("Sigspec() shares its slices with the Config: %+v", again)
	}
}

func TestSigspecDeprecatedQuirk(t *testing.T) {
	// location.cpp:807-820: the seed is the first sigspec, and only later
	// candidates are skipped when deprecated.
	sig := func(version, status string) string {
		if status != "" {
			status = ` status="` + status + `"`
		}
		return `<sigspec name="LOTW" version="` + version + `"` + status +
			`><tCONTACT><CALL required="1" /></tCONTACT><tSTATION><GRIDSQUARE /></tSTATION></sigspec>`
	}
	tests := []struct {
		name, sigspecs, want string
	}{
		{"deprecated first wins", sig("3.0", "deprecated") + sig("2.0", ""), "3.0"},
		{"deprecated second skipped", sig("2.0", "") + sig("3.0", "deprecated"), "2.0"},
		{"newest wins", sig("1.0", "") + sig("2.0", ""), "2.0"},
		{"equal keeps first", sig("2.0", "") + sig("2.00", ""), "2.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := ParseConfig(strings.NewReader(minimalConfig(tt.sigspecs)))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			if got := cfg.Sigspec().Version; got != tt.want {
				t.Errorf("Sigspec().Version = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestSigspecFieldOrder(t *testing.T) {
	// TrustedQSL keeps child elements in a std::multimap keyed by element
	// name (xml.h:31, insertion at xml.h:157), so make_sign_data and
	// tqsl_getGABBItCONTACTData walk tSTATION and tCONTACT in name order,
	// not document order. Equal names keep document order.
	sigspecs := `<sigspec name="LOTW" version="2.0"><tCONTACT><QSO_DATE required="1" /><BAND required="1" /><CALL /></tCONTACT>` +
		`<tSTATION><US_STATE /><CQZ /><GRIDSQUARE /></tSTATION></sigspec>`
	cfg, err := ParseConfig(strings.NewReader(minimalConfig(sigspecs)))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	ss := cfg.Sigspec()
	want := []SpecField{{"BAND", true}, {"CALL", false}, {"QSO_DATE", true}}
	if !slices.Equal(ss.Contact, want) {
		t.Errorf("Contact = %v, want %v", ss.Contact, want)
	}
	wantStation := []SpecField{{"CQZ", false}, {"GRIDSQUARE", false}, {"US_STATE", false}}
	if !slices.Equal(ss.Station, wantStation) {
		t.Errorf("Station = %v, want %v", ss.Station, wantStation)
	}
}

func TestBandOrder(t *testing.T) {
	// config.xml:154-186 sorted by operator< (location.cpp:175-195): suffix
	// M, then CM, then MM, then anything else; larger number first.
	want := strings.Fields(`2190M 630M 160M 80M 60M 40M 30M 20M 17M 15M 12M 10M 8M 6M 4M 2M 1.25M
		70CM 33CM 23CM 13CM 9CM 6CM 3CM 1.25CM 6MM 4MM 2.5MM 2MM 1MM SUBMM`)
	cfg := loadTestConfig(t, "config-11.35.xml")
	var got []string
	for _, b := range cfg.bands {
		got = append(got, b.name)
	}
	if !slices.Equal(got, want) {
		t.Errorf("band order:\n got %v\nwant %v", got, want)
	}

	b, ok := cfg.band("20M") // config.xml:165
	if !ok || b.low != 14000 || b.high != 14350 || b.spectrum != "HF" {
		t.Errorf("band(20M) = %+v, %v", b, ok)
	}
	b, ok = cfg.band("SUBMM") // config.xml:184
	if !ok || b.low != 300000 || b.high != 2000000000 || b.spectrum != "UHF" {
		t.Errorf("band(SUBMM) = %+v, %v", b, ok)
	}
	if _, ok := cfg.band("20m"); ok {
		t.Error("band(20m) found; band names are case-sensitive")
	}
}

func TestInferBand(t *testing.T) {
	// tqslconvert.cpp:603-637 over config.xml:154-186.
	cfg := loadTestConfig(t, "config-11.35.xml")
	tests := []struct{ freq, want string }{
		{"14.074", "20M"},
		{"10.1", "30M"},  // relaxed low edge 10000 kHz
		{"10.05", "30M"}, // 10050 kHz >= 10000
		{"144.2", "2M"},
		{"2400", "13CM"},
		{"0", ""},
		{"abc", ""},
		{"", ""},
		{"14.074abc", "20M"}, // atof reads the numeric prefix
		{" 7.074", "40M"},    // atof skips leading whitespace
		{"18.0", "17M"},      // relaxed low edge 18000 kHz
		{"24.5", "12M"},      // relaxed low edge 24000 kHz
		{"0.136", "2190M"},
		{"1.25", ""},
		{"222", "1.25M"},
		{"10368", "3CM"},
		{"1000000", "SUBMM"},
		{"-14.074", ""},
	}
	for _, tt := range tests {
		if got := cfg.inferBand(tt.freq); got != tt.want {
			t.Errorf("inferBand(%q) = %q, want %q", tt.freq, got, tt.want)
		}
	}
}

func TestInferBandOpenHigh(t *testing.T) {
	// tqslconvert.cpp:625-626: a non-HF band with high == 0 has no upper edge.
	cfg, err := ParseConfig(strings.NewReader(strings.Replace(minimalConfig(minimalSigspec),
		`<bands><band high="14350" low="14000" spectrum="HF">20M</band></bands>`,
		`<bands><band high="0" low="300000" spectrum="UHF">SUBMM</band></bands>`, 1)))
	if err != nil {
		t.Fatalf("ParseConfig: %v", err)
	}
	// atof reads the exponent, so 9e9 MHz is above the low edge of an open band.
	if got := cfg.inferBand("9e9"); got != "SUBMM" {
		t.Errorf("inferBand(9e9) = %q, want SUBMM", got)
	}
	if got := cfg.inferBand("500000"); got != "SUBMM" {
		t.Errorf("inferBand(500000) = %q, want SUBMM", got)
	}
}

// TestAtof compares atof with C atof in the C locale on named rows. Every
// want is the result glibc's atof gave for the input, as recorded in
// testdata/atof/glibc.txt. TrustedQSL calls atof on FREQ and FREQ_RX
// (tqslconvert.cpp:994, 998) and in tqsl_infer_band (tqslconvert.cpp:606).
// TestAtofMatchesGlibc checks the recorded values themselves.
func TestAtof(t *testing.T) {
	inf, nan := math.Inf(1), math.NaN()
	tests := []struct {
		in   string
		want float64
	}{
		{"14.074", 14.074},
		{"14.074abc", 14.074},
		{"abc", 0},
		{"", 0},
		{"  3.5", 3.5},
		{"+2", 2},
		{"-2.5", -2.5},
		{".5", 0.5},
		{"5.", 5},
		{"14.074.5", 14.074},
		{"-", 0},
		{".", 0},
		{"0", 0},
		{"0.0", 0},
		{"+14.074", 14.074},
		{"14,074", 14},
		{"14.074MHz", 14.074},
		{"1.4e1", 14},
		{"1e3", 1000},
		{"1E3", 1000},
		{"+.5e1", 5},
		{".e1", 0},
		{"1e", 1},
		{"1e+", 1},
		{"0e5", 0},
		{"1e-400", 0},
		{"1e5000", inf},
		{"9e9", 9e9},
		{"0x1A", 26},
		{"0x", 0},
		{"0x.", 0},
		{"0x0", 0},
		{"0x.8", 0.5},
		{"0x1p3", 8},
		{"0x1P", 1},
		{"inf", inf},
		{"Infinity", inf},
		{"infx", inf},
		{"-inf", -inf},
		{"nan", nan},
		{"-nan", nan},
	}
	for _, tt := range tests {
		got := atof(tt.in)
		if got != tt.want && !(math.IsNaN(got) && math.IsNaN(tt.want)) {
			t.Errorf("atof(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

// TestWithModeMap: tqsl_setADIFMode uppercases the key and the value and
// replaces an entry with the same key (location.cpp:1550-1566).
func TestWithModeMap(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	vara := func(c *Config) (QSO, error) {
		q := baseQSO()
		q.Mode = "VARA"
		return c.NormalizeQSO(q, NormalizeOptions{})
	}
	t.Run("adds", func(t *testing.T) {
		got, err := cfg.WithModeMap(map[string]string{"VARA": "DATA"})
		if err != nil {
			t.Fatalf("WithModeMap: %v", err)
		}
		q, err := vara(got)
		if err != nil || q.Mode != "DATA" {
			t.Errorf("VARA: Mode %q, err %v, want DATA", q.Mode, err)
		}
		_, err = vara(cfg)
		wantQSOError(t, err, "MODE", "Invalid MODE (VARA)")
	})
	t.Run("lowercase", func(t *testing.T) {
		got, err := cfg.WithModeMap(map[string]string{"vara": "data", "mfsk%vara": "cw"})
		if err != nil {
			t.Fatalf("WithModeMap: %v", err)
		}
		if g := got.mapMode("VARA", ""); g != "DATA" {
			t.Errorf("mapMode(VARA) = %q, want DATA", g)
		}
		if g := got.mapMode("MFSK", "VARA"); g != "CW" {
			t.Errorf("mapMode(MFSK, VARA) = %q, want CW", g)
		}
	})
	t.Run("replaces and leaves the receiver alone", func(t *testing.T) {
		if g := cfg.mapMode("CW", ""); g != "CW" {
			t.Fatalf("mapMode(CW) = %q before, want CW", g)
		}
		before := maps.Clone(cfg.adifMap)
		got, err := cfg.WithModeMap(map[string]string{"CW": "SSB", "VARA": "DATA"})
		if err != nil {
			t.Fatalf("WithModeMap: %v", err)
		}
		if g := got.mapMode("CW", ""); g != "SSB" {
			t.Errorf("copy: mapMode(CW) = %q, want SSB", g)
		}
		if g := cfg.mapMode("CW", ""); g != "CW" {
			t.Errorf("receiver: mapMode(CW) = %q, want CW", g)
		}
		if !maps.Equal(cfg.adifMap, before) {
			t.Error("receiver's ADIF map changed")
		}
		// The copy keeps the rest of the configuration.
		if !got.hasMode("CW") || got.sigspec.Name != cfg.sigspec.Name || len(got.bands) != len(cfg.bands) {
			t.Error("copy lost configuration data")
		}
	})
	t.Run("input map is not kept", func(t *testing.T) {
		m := map[string]string{"VARA": "DATA"}
		got, err := cfg.WithModeMap(m)
		if err != nil {
			t.Fatalf("WithModeMap: %v", err)
		}
		m["VARA"] = "CW"
		if g := got.mapMode("VARA", ""); g != "DATA" {
			t.Errorf("mapMode(VARA) = %q after the caller changed m, want DATA", g)
		}
	})
	t.Run("again adds and replaces", func(t *testing.T) {
		first, err := cfg.WithModeMap(map[string]string{"VARA": "DATA", "ARDOP": "DATA"})
		if err != nil {
			t.Fatalf("WithModeMap: %v", err)
		}
		second, err := first.WithModeMap(map[string]string{"VARA": "CW"})
		if err != nil {
			t.Fatalf("WithModeMap: %v", err)
		}
		if g := second.mapMode("VARA", ""); g != "CW" {
			t.Errorf("mapMode(VARA) = %q, want CW", g)
		}
		if g := second.mapMode("ARDOP", ""); g != "DATA" {
			t.Errorf("mapMode(ARDOP) = %q, want DATA", g)
		}
		if g := first.mapMode("VARA", ""); g != "DATA" {
			t.Errorf("first: mapMode(VARA) = %q, want DATA", g)
		}
	})
	t.Run("unknown target", func(t *testing.T) {
		// TrustedQSL checks the target only when a QSO uses it.
		got, err := cfg.WithModeMap(map[string]string{"VARA": "BOGUS"})
		if err != nil {
			t.Fatalf("WithModeMap: %v", err)
		}
		_, err = vara(got)
		wantQSOError(t, err, "MODE", "Invalid MODE (BOGUS)")
	})
	t.Run("empty", func(t *testing.T) {
		got, err := cfg.WithModeMap(nil)
		if err != nil || got == cfg || !maps.Equal(got.adifMap, cfg.adifMap) {
			t.Errorf("WithModeMap(nil) = %p, %v, want a copy of the same map", got, err)
		}
	})
	for _, tc := range []struct {
		name string
		m    map[string]string
	}{
		{"empty key", map[string]string{"": "DATA"}},
		{"empty value", map[string]string{"VARA": ""}},
		{"NUL in key", map[string]string{"VA\x00RA": "DATA"}},
		{"NUL in value", map[string]string{"VARA": "DA\x00TA"}},
		{"case conflict", map[string]string{"vara": "DATA", "VARA": "CW"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := cfg.WithModeMap(tc.m)
			if !errors.Is(err, ErrConfig) || got != nil {
				t.Errorf("WithModeMap = %v, %v, want nil and ErrConfig", got, err)
			}
		})
	}
	t.Run("same value in two cases", func(t *testing.T) {
		if _, err := cfg.WithModeMap(map[string]string{"vara": "DATA", "VARA": "data"}); err != nil {
			t.Errorf("WithModeMap: %v", err)
		}
	})
	t.Run("nil receiver", func(t *testing.T) {
		var c *Config
		if got, err := c.WithModeMap(nil); !errors.Is(err, ErrConfig) || got != nil {
			t.Errorf("WithModeMap = %v, %v, want nil and ErrConfig", got, err)
		}
	})
	// testdata/tq8/*/chained was generated with tqsl_setADIFMode("CW", "SSB")
	// and ("SSB", "DATA"): contacts come out DATA after tCERT and tSTATION,
	// then SSB.
	t.Run("chained", func(t *testing.T) {
		c := loadTQ8Case(t, "chained")
		if len(c.ModeMap) != 2 {
			t.Fatalf("case has %d mode map entries, want 2", len(c.ModeMap))
		}
		for _, version := range fixtureVersions() {
			cs := newCaseSigner(t, version, c)
			if g := cs.cfg.mapMode("CW", ""); g != "SSB" {
				t.Fatalf("mapMode(CW) = %q, want SSB", g)
			}
			out, rep, err := cs.sign(t, 1)
			cs.checkRun(t, 1, out, rep, err)
		}
	})
}

// TestAtofMatchesGlibc compares atof with the output of testdata/atof/atof.c
// for every input listed there. Lines are "hex of input", a tab, then the
// IEEE-754 bits of C atof's result or "nan". Bits are compared, so the sign
// of a zero counts.
func TestAtofMatchesGlibc(t *testing.T) {
	n := 0
	for i, line := range strings.Split(string(readTestdata(t, "atof/glibc.txt")), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		hexIn, rec, ok := strings.Cut(line, "\t")
		in, err := hex.DecodeString(hexIn)
		if !ok || err != nil {
			t.Fatalf("testdata/atof/glibc.txt:%d: malformed line %q", i+1, line)
		}
		n++
		got := atof(string(in))
		if rec == "nan" {
			if !math.IsNaN(got) {
				t.Errorf("atof(%q) = %v, glibc NaN", in, got)
			}
			continue
		}
		want, err := strconv.ParseUint(rec, 16, 64)
		if err != nil || len(rec) != 16 {
			t.Fatalf("testdata/atof/glibc.txt:%d: malformed result %q", i+1, rec)
		}
		if bits := math.Float64bits(got); bits != want {
			t.Errorf("atof(%q) = %v (%016x), glibc %016x (%v)", in, got, bits, want, math.Float64frombits(want))
		}
	}
	if n == 0 {
		t.Fatal("testdata/atof/glibc.txt has no inputs")
	}
}

func TestMapMode(t *testing.T) {
	// Map: config.xml:13,67,68,139,140 (init_adif_map, location.cpp:1486-1540).
	// Lookup order: tqslconvert.cpp:1409-1427.
	cfg := loadTestConfig(t, "config-11.35.xml")
	tests := []struct{ mode, submode, want string }{
		{"MFSK", "FT4", "FT4"},  // :67
		{"MFSK", "JS8", "DATA"}, // :68
		{"SSB", "USB", "SSB"},   // :139
		{"usb", "", "SSB"},      // text key USB, query uppercased
		{"CW", "", "CW"},        // :13 maps CW to CW
		{"DATA", "", ""},        // a mode, but no adifmap key
		{"mfsk", "ft4", "FT4"},  // mode%submode, uppercased
		{"XYZ", "FT4", "FT4"},   // bare submode fallback
		{"CW", "XYZ", "CW"},     // mode fallback
		{"XYZ", "XYZ", ""},
		{"", "", ""},
	}
	for _, tt := range tests {
		if got := cfg.mapMode(tt.mode, tt.submode); got != tt.want {
			t.Errorf("mapMode(%q, %q) = %q, want %q", tt.mode, tt.submode, got, tt.want)
		}
	}
	// config.xml:7621-7622.
	for _, m := range []string{"CW", "DATA"} {
		if !cfg.hasMode(m) {
			t.Errorf("hasMode(%q) = false, want true", m)
		}
	}
	if cfg.hasMode("cw") {
		t.Error(`hasMode("cw") = true; the mode set is case-sensitive`)
	}
}

func TestPropMode(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	if !cfg.hasPropMode("SAT") { // config.xml:7690
		t.Error("hasPropMode(SAT) = false, want true")
	}
	if cfg.hasPropMode("Satellite") {
		t.Error("hasPropMode(Satellite) = true; the key is the name attribute")
	}
}

func TestSatelliteCaseQuirk(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	if !cfg.hasSatellite("AO-7") { // config.xml:7711
		t.Error("hasSatellite(AO-7) = false, want true")
	}
	// config.xml:7722 names it "Arsene"; TQSL uppercases SAT_NAME first, so
	// it never validates.
	if cfg.hasSatellite("ARSENE") {
		t.Error("hasSatellite(ARSENE) = true, want false")
	}
}

func TestLocPages(t *testing.T) {
	// config.xml:7513-7611.
	cfg := loadTestConfig(t, "config-11.35.xml")
	pages := cfg.pages()
	if len(pages) == 0 || pages[0].id != 1 || pages[0].follows != 0 {
		t.Fatalf("first page = %+v, want Id 1 follows 0", pages)
	}
	want1 := strings.Fields("CALL DXCC GRIDSQUARE ITUZ CQZ IOTA ZERR")
	if !slices.Equal(pages[0].fields, want1) {
		t.Errorf("page 1 fields = %v, want %v", pages[0].fields, want1)
	}
	for i := 1; i < len(pages); i++ {
		if pages[i-1].id >= pages[i].id {
			t.Errorf("pages not in Id order: %d then %d", pages[i-1].id, pages[i].id)
		}
	}

	var next *locPage
	for i := range pages {
		p := &pages[i]
		if p.follows == 1 && p.dependsOn == "DXCC" && p.dependency == "291" {
			next = p
			break
		}
	}
	if next == nil {
		t.Fatal("no page follows 1 with DXCC=291")
	}
	if next.id != 2 {
		t.Errorf("DXCC 291 page Id = %d, want 2", next.id)
	}
	want2 := strings.Fields("US_STATE US_COUNTY US_PARK ZERR")
	if !slices.Equal(next.fields, want2) {
		t.Errorf("DXCC 291 page fields = %v, want %v", next.fields, want2)
	}
}

func TestLocField(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")

	// config.xml:784.
	f, ok := cfg.locField("CQZ")
	if !ok || f.typ != "I" || f.intype != 2 || f.flags != 0 || f.lower != 1 || f.upper != 40 || f.dependsOn != "" {
		t.Errorf("CQZ = %+v, %v", f, ok)
	}
	// config.xml:1317.
	f, ok = cfg.locField("IOTA")
	if !ok || f.typ != "C" || f.intype != 1 || f.flags&1 == 0 {
		t.Errorf("IOTA = %+v, %v", f, ok)
	}
	// config.xml:7511.
	if f, ok = cfg.locField("ZERR"); !ok || f.intype != 4 {
		t.Errorf("ZERR = %+v, %v", f, ok)
	}
	// config.xml:7451-7453: flags 4 (SELNXT), dependsOn DXCC, enums by entity.
	f, ok = cfg.locField("US_STATE")
	if !ok || f.flags != 4 || f.dependsOn != "DXCC" {
		t.Fatalf("US_STATE = %+v, %v", f, ok)
	}
	if hi := f.enums["110"]; len(hi) != 1 || hi[0].value != "HI" || hi[0].label != "Hawaii" ||
		hi[0].zonemap != "61:31" {
		t.Errorf("US_STATE enums[110] = %+v", hi)
	}
	// config.xml:5899, 6126.
	f, _ = cfg.locField("US_COUNTY")
	if f.dependsOn != "US_STATE" || !slices.ContainsFunc(f.enums["TX"], func(e enumItem) bool {
		return e.value == "Travis" && e.label == "Travis"
	}) {
		t.Errorf("US_COUNTY enums[TX] lacks Travis (dependsOn %q)", f.dependsOn)
	}
	// config.xml:813-814: area attribute.
	f, _ = cfg.locField("FI_KUNTA")
	if k := f.enums["224"]; len(k) == 0 || k[0].value != "100" || k[0].label != "Somero" || k[0].area != "1" {
		t.Errorf("FI_KUNTA enums[224][0] = %+v", k)
	}
	// config.xml:700-701: enums without a dependency use the "" key.
	f, _ = cfg.locField("AU_STATE")
	if a := f.enums[""]; len(a) != 8 || a[0].value != "ACT" {
		t.Errorf("AU_STATE enums[\"\"] = %+v", a)
	}
	if _, ok := cfg.locField("NOPE"); ok {
		t.Error("locField(NOPE) found")
	}
}

func TestDXCC(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	// config.xml:579.
	e, ok := cfg.dxcc(291)
	if !ok || e.arrlID != 291 || e.name != "UNITED STATES OF AMERICA" || e.deleted ||
		e.valid != "1945-11-15 00:00:00" || e.invalid != "" {
		t.Errorf("dxcc(291) = %+v, %v", e, ok)
	}
	// The zonemap is stored as written (config.xml:579).
	wantZones := "08:05,08:04,07:04,07:03,06:04,06:03"
	if e.zonemap != wantZones {
		t.Errorf("dxcc(291).zonemap = %q, want %q", e.zonemap, wantZones)
	}
	// config.xml:297.
	e, ok = cfg.dxcc(2)
	if !ok || !e.deleted || e.invalid != "1991-03-31 00:00:00" {
		t.Errorf("dxcc(2) = %+v, %v", e, ok)
	}
	// config.xml:295: no zonemap.
	if e, ok = cfg.dxcc(0); !ok || e.name != "-NONE-" || e.zonemap != "" {
		t.Errorf("dxcc(0) = %+v, %v", e, ok)
	}
	if _, ok := cfg.dxcc(99999); ok {
		t.Error("dxcc(99999) found")
	}
}

// bombStream returns a gzip stream that opens a <tqslconfig> element and then
// decompresses to more than 4 MiB of spaces. Spaces keep the XML decoder
// reading, so only the size guard can stop it.
func bombStream(t testing.TB) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(zw, `<tqslconfig majorversion="11" minorversion="35">`); err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte(" "), 1<<20)
	for range 5 {
		if _, err := zw.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseConfigErrors(t *testing.T) {
	x35 := readTestdata(t, "config-11.35.xml")
	tq6 := readTestdata(t, "config-11.34.tq6")

	tests := []struct {
		name string
		data []byte
		want string // substring of the error message
	}{
		{"empty", nil, "no tqslconfig"},
		{"not xml", []byte("hello, world"), "no tqslconfig"},
		{"syntax error", []byte("<tqslconfig majorversion=\"11\" minorversion=\"35\"><bands>"), "XML"},
		{"wrong root", []byte(`<foo majorversion="11" minorversion="35" />`), "no tqslconfig"},
		{"tqsldata without config", []byte(`<tqsldata><tqslcerts /></tqsldata>`), "no tqslconfig"},
		{"truncated gzip", tq6[:len(tq6)/2], "unexpected EOF"},
		{"gzip header only", tq6[:10], "EOF"},
		{"gzip bomb", bombStream(t), "4 MiB"},
		{"plain too large", append([]byte(`<tqslconfig majorversion="11" minorversion="35">`),
			bytes.Repeat([]byte(" "), 4<<20)...), "4 MiB"},
		{"missing sigspecs", dropSection(t, x35, "sigspecs"), "it does not have a sigspecs section"}, // location.cpp:793
		{"no sigspec", []byte(minimalConfig("")), "it does not have a sigspec section"},              // location.cpp:802
		{"missing tCONTACT", []byte(minimalConfig(`<sigspec name="LOTW" version="2.0"><tSTATION><CQZ /></tSTATION></sigspec>`)),
			"missing sigspec.tCONTACT"}, // location.cpp:830
		{"empty tCONTACT", []byte(minimalConfig(`<sigspec name="LOTW" version="2.0"><tCONTACT></tCONTACT><tSTATION><CQZ /></tSTATION></sigspec>`)),
			"empty sigspec.tCONTACT"}, // location.cpp:837
		{"missing tSTATION", []byte(minimalConfig(`<sigspec name="LOTW" version="2.0"><tCONTACT><CALL /></tCONTACT></sigspec>`)),
			"missing sigspec.tSTATION"}, // location.cpp:845
		{"empty tSTATION", []byte(minimalConfig(`<sigspec name="LOTW" version="2.0"><tCONTACT><CALL /></tCONTACT><tSTATION /></sigspec>`)),
			"missing tSTATION.specfield"}, // location.cpp:854
		{"page missing Id", []byte(strings.Replace(minimalConfig(minimalSigspec), `<page Id="1" follows="0">`, `<page follows="0">`, 1)),
			"page missing ID"}, // location.cpp:1654
		{"page Id zero", []byte(strings.Replace(minimalConfig(minimalSigspec), `<page Id="1" follows="0">`, `<page Id="0" follows="0">`, 1)),
			"page missing ID"}, // location.cpp:1654
		{"field missing Id", []byte(strings.Replace(minimalConfig(minimalSigspec), `<field Id="CALL" `, `<field `, 1)),
			"field missing ID"}, // location.cpp:1672
	}
	// TrustedQSL has no message of its own for these sections; the text
	// follows the sigspecs one (location.cpp:793).
	for _, section := range []string{"bands", "modes", "adifmap", "propmodes", "satellites", "dxcc", "locfields", "locpages"} {
		tests = append(tests, struct {
			name string
			data []byte
			want string
		}{"missing " + section, dropSection(t, x35, section), "it does not have a " + section + " section"})
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := ParseConfig(bytes.NewReader(tt.data))
			if err == nil {
				t.Fatalf("ParseConfig succeeded (%v), want error", cfg)
			}
			if !errors.Is(err, ErrConfig) {
				t.Errorf("err = %v, want ErrConfig", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("err = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

// errReader fails every read.
type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("disk on fire") }

func TestParseConfigReadError(t *testing.T) {
	_, err := ParseConfig(errReader{})
	if !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "disk on fire") {
		t.Errorf("err = %v, want ErrConfig wrapping the read error", err)
	}
}

func TestParseConfigNilReader(t *testing.T) {
	if _, err := ParseConfig(nil); !errors.Is(err, ErrConfig) {
		t.Errorf("err = %v, want ErrConfig", err)
	}
}

func FuzzParseConfig(f *testing.F) {
	// Seeds live in testdata/fuzz/FuzzParseConfig.
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := ParseConfig(bytes.NewReader(data))
		if err != nil {
			if !errors.Is(err, ErrConfig) && !errors.Is(err, ErrConfigOutdated) {
				t.Fatalf("error does not wrap a sentinel: %v", err)
			}
			return
		}
		cfg.Version()
		cfg.Sigspec()
		cfg.inferBand("14.074")
		cfg.mapMode("MFSK", "FT4")
		// A page may name an undefined field and a zonemap may be junk, by
		// design, so validating a station is where those surface, and only as
		// one of the two station-side errors.
		ids := slices.Sorted(maps.Keys(cfg.entities))
		stations := []Station{usStation()}
		for _, id := range ids[:min(len(ids), 3)] {
			stations = append(stations, Station{Call: "W1AW", DXCC: id, ITUZ: 7, CQZ: 4})
		}
		for _, st := range stations {
			if err := cfg.ValidateStation(st); err != nil && !errors.Is(err, ErrConfig) && !errors.Is(err, ErrInvalidStation) {
				t.Fatalf("ValidateStation(DXCC %d): error wraps neither ErrConfig nor ErrInvalidStation: %v", st.DXCC, err)
			}
			if _, err := cfg.UnselectedStationFields(st); err != nil && !errors.Is(err, ErrConfig) && !errors.Is(err, ErrInvalidStation) {
				t.Fatalf("UnselectedStationFields(DXCC %d): unexpected error: %v", st.DXCC, err)
			}
		}
	})
}

func BenchmarkParseConfig(b *testing.B) {
	for _, name := range []string{"config-11.35.xml", "config-11.34.tq6"} {
		data := readTestdata(b, name)
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for b.Loop() {
				if _, err := ParseConfig(bytes.NewReader(data)); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// setEntityZonemap returns b with the zonemap attribute of DXCC entity id set
// to zm, adding the attribute when the entity has none.
func setEntityZonemap(t testing.TB, b []byte, id, zm string) []byte {
	t.Helper()
	re := regexp.MustCompile(`(<entity arrlId="` + id + `"[^>]*?)( zonemap="[^"]*")?>`)
	loc := re.FindSubmatchIndex(b)
	if loc == nil {
		t.Fatalf("entity %s not found", id)
	}
	out := slices.Clone(b[:loc[3]])
	out = append(out, ` zonemap="`+zm+`">`...)
	return append(out, b[loc[1]:]...)
}

// TestParseConfigAcceptsUnusedBadData: TrustedQSL reads a zonemap only when a
// zone check runs (inMap, location.cpp:1683-1717) and checks a page's fields
// only when it creates a station location (make_page, location.cpp:2187-2193,
// called from 2229-2234; init_loc_maps, 1638-1678, checks Ids only). A fault
// there must not stop the configuration from loading. A zonemap fault in a
// part no station uses does not matter later either. A page that names an
// undefined field fails every station, as in TrustedQSL.
func TestParseConfigAcceptsUnusedBadData(t *testing.T) {
	x35 := readTestdata(t, "config-11.35.xml")
	tests := []struct {
		name        string
		data        []byte
		wantStation bool // a station later gets a configuration error
	}{
		{"entity zonemap x", setEntityZonemap(t, x35, "2", "x"), false},
		{"entity zonemap trailing comma", setEntityZonemap(t, x35, "2", "08:05,"), false},
		{"entity zonemap space after comma", setEntityZonemap(t, x35, "2", "08:05, 07:04"), false},
		{"enum zonemap x", replaceOnce(t, x35, `<enum value="HI" zonemap="61:31">`, `<enum value="HI" zonemap="x">`), false},
		{"unused page names an undefined field", replaceOnce(t, x35, `</locpages>`,
			`<page Id="900" follows="800"><pageField>NOPE</pageField></page></locpages>`), true},
		{"unused page with an empty pageField", replaceOnce(t, x35, `</locpages>`,
			`<page Id="900" follows="800"><pageField></pageField></page></locpages>`), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := ParseConfig(bytes.NewReader(tt.data))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			// None of the zonemap edits touches what a Texas station uses.
			err = cfg.ValidateStation(usStation())
			if tt.wantStation != errors.Is(err, ErrConfig) || (err != nil && !tt.wantStation) {
				t.Errorf("ValidateStation(usStation) = %v, want a configuration error: %v", err, tt.wantStation)
			}
		})
	}
}

// TestZonemapParsedAtUse: the zone check reads the stored zonemap with
// strtok_r and sscanf("%d:%d") (location.cpp:1696-1715), so a map the old
// strict parser refused still decides.
func TestZonemapParsedAtUse(t *testing.T) {
	x35 := readTestdata(t, "config-11.35.xml")
	tests := []struct {
		name    string
		zonemap string
		wantErr bool
	}{
		{"space before a pair", "08:05, 07:04", false},
		{"trailing comma", "07:04,", false},
		{"leading comma", ",07:04", false},
		{"empty part", "08:05,,07:04", false},
		{"junk after the pair", "07:04abc", false},
		{"pair absent", "08:05,", true},
		{"no part at all", ",", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := ParseConfig(bytes.NewReader(setEntityZonemap(t, x35, "291", tt.zonemap)))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			err = cfg.ValidateStation(usStation()) // ITU 7, CQ 4
			if tt.wantErr {
				if !errors.Is(err, ErrInvalidStation) || !strings.Contains(err.Error(), "Invalid zone selections") {
					t.Errorf("ValidateStation = %v, want a zone error", err)
				}
			} else if err != nil {
				t.Errorf("ValidateStation: %v", err)
			}
		})
	}
}

// TestParseConfigLimits: both real configurations are under the cap, the cap
// is exact, and nesting is limited to maxXMLDepth elements counted from the
// root. The limits are hardening; TrustedQSL has neither.
func TestParseConfigLimits(t *testing.T) {
	for _, name := range testConfigs {
		t.Run("ParseConfig "+name, func(t *testing.T) {
			if _, err := ParseConfig(bytes.NewReader(readTestdata(t, name))); err != nil {
				t.Fatal(err)
			}
		})
	}
	t.Run("ParseTQ6 config-11.34.tq6", func(t *testing.T) {
		if _, err := ParseTQ6(bytes.NewReader(readTestdata(t, "config-11.34.tq6"))); err != nil {
			t.Fatal(err)
		}
	})

	pad := func(doc string, size int) []byte {
		if len(doc) > size {
			t.Fatalf("document is %d bytes, over %d", len(doc), size)
		}
		return append([]byte(doc), bytes.Repeat([]byte(" "), size-len(doc))...)
	}
	cfgDoc := minimalConfig(minimalSigspec)
	tq6Cfg := string(tq6Doc("", cfgDoc))
	t.Run("size", func(t *testing.T) {
		for _, tt := range []struct {
			name string
			doc  string
			run  func([]byte) error
		}{
			{"ParseConfig", cfgDoc, func(b []byte) error { _, err := ParseConfig(bytes.NewReader(b)); return err }},
			{"ParseTQ6", tq6Cfg, func(b []byte) error { _, err := ParseTQ6(bytes.NewReader(b)); return err }},
		} {
			// Trailing white space after the root is ignored, so the only
			// thing that changes between the two inputs is the size.
			for _, gz := range []bool{false, true} {
				name := tt.name
				if gz {
					name += " gzip"
				}
				t.Run(name, func(t *testing.T) {
					enc := func(b []byte) []byte {
						if gz {
							return gzipBytes(t, b)
						}
						return b
					}
					if err := tt.run(enc(pad(tt.doc, maxConfigSize))); err != nil {
						t.Errorf("exactly %d bytes: %v", maxConfigSize, err)
					}
					err := tt.run(enc(pad(tt.doc, maxConfigSize+1)))
					if !errors.Is(err, errConfigTooLarge) || !strings.Contains(err.Error(), "4 MiB") {
						t.Errorf("%d bytes: err = %v, want the 4 MiB cap error", maxConfigSize+1, err)
					}
				})
			}
		}
	})

	nested := func(n int) string { return strings.Repeat("<a>", n) + strings.Repeat("</a>", n) }
	// Each case puts n nested elements below a parent that is base elements
	// deep, counting the root as 1.
	configCases := []struct {
		name string
		base int
		doc  func(t *testing.T, n int) string
	}{
		{"unknown section", 1, func(t *testing.T, n int) string {
			return string(replaceOnce(t, []byte(cfgDoc), `</tqslconfig>`, nested(n)+`</tqslconfig>`))
		}},
		{"inside a decoded section", 2, func(t *testing.T, n int) string {
			return string(replaceOnce(t, []byte(cfgDoc), `<modes>`, `<modes>`+nested(n)))
		}},
		{"inside tqsldata", 2, func(t *testing.T, n int) string {
			return "<tqsldata>" + string(replaceOnce(t, []byte(cfgDoc), `</tqslconfig>`, nested(n)+`</tqslconfig>`)) + "</tqsldata>"
		}},
	}
	tq6Cases := []struct {
		name string
		base int
		doc  func(t *testing.T, n int) string
	}{
		{"inside the config", 2, func(t *testing.T, n int) string {
			return string(tq6Doc("", string(replaceOnce(t, []byte(cfgDoc), `</tqslconfig>`, nested(n)+`</tqslconfig>`))))
		}},
		{"inside a decoded config section", 3, func(t *testing.T, n int) string {
			return string(tq6Doc("", string(replaceOnce(t, []byte(cfgDoc), `<modes>`, `<modes>`+nested(n)))))
		}},
		{"unknown child of tqsldata", 1, func(t *testing.T, n int) string {
			return "<tqsldata>" + nested(n) + "</tqsldata>"
		}},
		{"unknown child of tqslcerts", 2, func(t *testing.T, n int) string {
			return string(tq6Doc(nested(n), ""))
		}},
	}
	for _, tt := range configCases {
		t.Run("ParseConfig "+tt.name, func(t *testing.T) {
			if _, err := ParseConfig(strings.NewReader(tt.doc(t, maxXMLDepth-tt.base))); err != nil {
				t.Errorf("depth %d: %v", maxXMLDepth, err)
			}
			_, err := ParseConfig(strings.NewReader(tt.doc(t, maxXMLDepth+1-tt.base)))
			if !errors.Is(err, ErrConfig) || !strings.Contains(err.Error(), "32") {
				t.Errorf("depth %d: err = %v, want ErrConfig naming the limit 32", maxXMLDepth+1, err)
			}
		})
	}
	for _, tt := range tq6Cases {
		t.Run("ParseTQ6 "+tt.name, func(t *testing.T) {
			if _, err := ParseTQ6(strings.NewReader(tt.doc(t, maxXMLDepth-tt.base))); err != nil {
				t.Errorf("depth %d: %v", maxXMLDepth, err)
			}
			_, err := ParseTQ6(strings.NewReader(tt.doc(t, maxXMLDepth+1-tt.base)))
			if !errors.Is(err, ErrTQ6) || !strings.Contains(err.Error(), "32") {
				t.Errorf("depth %d: err = %v, want ErrTQ6 naming the limit 32", maxXMLDepth+1, err)
			}
		})
	}
}

// TestParseConfigSyntaxErrorLines pins the line numbers in syntax errors. The
// depth limit wraps the decoder, and wrapping it the wrong way reports every
// error on line 1. The texts are what the parser said before the depth limit
// existed.
func TestParseConfigSyntaxErrorLines(t *testing.T) {
	cfg := "<tqslconfig majorversion=\"11\" minorversion=\"34\">\n<bands>\n<band>20M</band>\n<band>\n</bands>\n</tqslconfig>\n"
	tests := []struct {
		name string
		run  func() error
		want string
	}{
		{"ParseConfig mismatch in a decoded section", func() error { _, err := ParseConfig(strings.NewReader(cfg)); return err },
			"gabbi: invalid configuration: XML: XML syntax error on line 5: element <band> closed by </bands>"},
		{"ParseConfig mismatch in a skipped section", func() error {
			_, err := ParseConfig(strings.NewReader("<tqsldata>\n<tqslconfig majorversion=\"11\" minorversion=\"34\">\n<unknown>\n<a>\n</unknown>\n</tqslconfig></tqsldata>\n"))
			return err
		}, "gabbi: invalid configuration: XML: XML syntax error on line 5: element <a> closed by </unknown>"},
		{"ParseConfig garbage after the root", func() error {
			_, err := ParseConfig(strings.NewReader(minimalConfig(minimalSigspec) + "\n\n<"))
			return err
		}, "gabbi: invalid configuration: XML: XML syntax error on line 13: unexpected EOF"},
		{"ParseTQ6 garbage after the root", func() error {
			_, err := ParseTQ6(strings.NewReader("<tqsldata>\n\n<tqslcerts></tqslcerts>\n</tqsldata>\n\n<"))
			return err
		}, "gabbi: invalid .tq6 file: XML syntax error on line 6: unexpected EOF"},
		{"ParseTQ6 mismatch in the certificates", func() error {
			_, err := ParseTQ6(strings.NewReader("<tqsldata>\n<tqslcerts>\n<rootcert>\n</cacert>\n</tqslcerts></tqsldata>\n"))
			return err
		}, "gabbi: invalid .tq6 file: XML syntax error on line 4: element <rootcert> closed by </cacert>"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.run(); err == nil || err.Error() != tt.want {
				t.Errorf("err = %v, want %q", err, tt.want)
			}
		})
	}
}

// TestParseConfigFirstWins: getFirstElement(name) is equal_range(name).first
// (xml.h:168-174), and the multimap keeps equal keys in insertion order
// (xml.h:157), so the first of two sections, and the first <tqslconfig> in a
// <tqsldata>, is the one TrustedQSL reads.
func TestParseConfigFirstWins(t *testing.T) {
	t.Run("two bands sections", func(t *testing.T) {
		doc := replaceOnce(t, []byte(minimalConfig(minimalSigspec)), `</tqslconfig>`,
			`<bands><band high="7300" low="7000" spectrum="HF">40M</band></bands></tqslconfig>`)
		cfg, err := ParseConfig(bytes.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := cfg.band("20M"); !ok {
			t.Error("band 20M of the first section is missing")
		}
		if _, ok := cfg.band("40M"); ok {
			t.Error("band 40M of the second section was read")
		}
	})
	second := strings.Replace(minimalConfig(minimalSigspec), `minorversion="34"`, `minorversion="36"`, 1)
	doc := "<tqsldata><tqslcerts></tqslcerts>" + minimalConfig(minimalSigspec) + second + "</tqsldata>"
	t.Run("two tqslconfig in tqsldata, ParseConfig", func(t *testing.T) {
		cfg, err := ParseConfig(strings.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		if major, minor := cfg.Version(); major != 11 || minor != 34 {
			t.Errorf("Version = %d.%d, want 11.34", major, minor)
		}
	})
	t.Run("two tqslconfig in tqsldata, ParseTQ6", func(t *testing.T) {
		tq6, err := ParseTQ6(strings.NewReader(doc))
		if err != nil {
			t.Fatal(err)
		}
		if major, minor := tq6.Config.Version(); major != 11 || minor != 34 {
			t.Errorf("Version = %d.%d, want 11.34", major, minor)
		}
	})
}

// TestEnumGroupSelection: update_page picks <enums> elements one way for a
// field with dependsOn and another for one without (location.cpp:1965-2044).
func TestEnumGroupSelection(t *testing.T) {
	const locfields = `<locfields>
<field Id="CALL" flags="0" intype="2" label="Call Sign" len="20" type="C" />
<field Id="DXCC" flags="0" intype="2" label="DXCC" len="20" type="C" />
<field Id="D" flags="0" intype="2" label="D" len="20" type="C"><enums><enum value="x">X</enum><enum value="y">Y</enum></enums></field>
<field Id="A" dependsOn="D" flags="0" intype="2" label="A" len="20" type="C">
<enums dependency="x"><enum value="A1">A1</enum></enums>
<enums><enum value="NOATTR">no attribute</enum></enums>
<enums dependency=""><enum value="EMPTY">empty</enum></enums>
<enums dependency="x"><enum value="A2">A2</enum></enums>
</field>
<field Id="B" flags="0" intype="2" label="B" len="20" type="C">
<enums dependency="zz"><enum value="B1">B1</enum></enums>
<enums><enum value="B2">B2</enum></enums>
</field>
<field Id="C" flags="0" intype="2" label="C" len="20" type="C">
<enums><enum value="C1">C1</enum></enums>
<enums dependency="q"><enum value="C2">C2</enum></enums>
</field>
</locfields>`
	const locpages = `<locpages><page Id="1" follows="0"><pageField>CALL</pageField><pageField>DXCC</pageField><pageField>D</pageField><pageField>A</pageField><pageField>B</pageField><pageField>C</pageField></page></locpages>`
	doc := configWithLocation(t, locfields, locpages)
	cfg, err := ParseConfig(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	values := func(f locField, dep string) []string {
		var out []string
		for _, e := range f.enums[dep] {
			out = append(out, e.value)
		}
		return out
	}
	a, _ := cfg.locField("A")
	if got := values(a, "x"); !slices.Equal(got, []string{"A1", "A2"}) {
		t.Errorf("A[x] = %v, want [A1 A2]: every group with dependency x, in document order", got)
	}
	if got := values(a, ""); !slices.Equal(got, []string{"EMPTY"}) {
		t.Errorf("A[\"\"] = %v, want [EMPTY]: dependency=\"\" counts, a missing attribute does not", got)
	}
	b, _ := cfg.locField("B")
	if got := values(b, ""); !slices.Equal(got, []string{"B1"}) {
		t.Errorf("B[\"\"] = %v, want [B1]: only the first <enums>, whatever its dependency", got)
	}
	if len(b.enums) != 1 {
		t.Errorf("B has %d groups, want 1", len(b.enums))
	}
	c, _ := cfg.locField("C")
	if got := values(c, ""); !slices.Equal(got, []string{"C1"}) {
		t.Errorf("C[\"\"] = %v, want [C1]", got)
	}

	st := func(a, b, c string) Station {
		return Station{Call: "W1AW", DXCC: 291, Fields: map[string]string{"D": "x", "A": a, "B": b, "C": c}}
	}
	tests := []struct {
		name string
		st   Station
		bad  string // field expected to be rejected, "" for none
	}{
		{"first group of dependency x", st("A1", "B1", "C1"), ""},
		{"second group of dependency x", st("A2", "B1", "C1"), ""},
		{"group without the attribute", st("NOATTR", "B1", "C1"), "A"},
		{"group with dependency empty, D is x", st("EMPTY", "B1", "C1"), "A"},
		{"second enums of a field without dependsOn", st("A1", "B2", "C1"), "B"},
		{"second enums of C", st("A1", "B1", "C2"), "C"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := cfg.ValidateStation(tt.st)
			if tt.bad == "" {
				if err != nil {
					t.Fatalf("ValidateStation: %v", err)
				}
				return
			}
			var se *stationError
			if !errors.As(err, &se) || se.field != tt.bad {
				t.Errorf("ValidateStation = %v, want a station error for %s", err, tt.bad)
			}
		})
	}
}

// configWithLocation returns minimalConfig with its <locfields> and
// <locpages> sections replaced.
func configWithLocation(t testing.TB, locfields, locpages string) []byte {
	t.Helper()
	doc := minimalConfig(minimalSigspec)
	for _, r := range []struct{ name, body string }{{"locfields", locfields}, {"locpages", locpages}} {
		re := regexp.MustCompile(`(?s)<` + r.name + `>.*?</` + r.name + `>`)
		if !re.MatchString(doc) {
			t.Fatalf("no %s section", r.name)
		}
		doc = re.ReplaceAllLiteralString(doc, r.body)
	}
	return []byte(doc)
}

// TestZonemapMatchesGlibc compares scanZonemap with the output of
// testdata/zonemap/zonemap.c for every map listed there. Each line is the
// hex of a zonemap, a tab, then the ITU:CQ pair after each part, separated by
// spaces, with "?" for a value no part has assigned.
func TestZonemapMatchesGlibc(t *testing.T) {
	render := func(v int, set bool) string {
		if !set {
			return "?"
		}
		return strconv.Itoa(v)
	}
	n := 0
	for i, line := range strings.Split(string(readTestdata(t, "zonemap/glibc.txt")), "\n") {
		if line == "" || line[0] == '#' {
			continue
		}
		hexIn, want, ok := strings.Cut(line, "\t")
		in, err := hex.DecodeString(hexIn)
		if !ok || err != nil {
			t.Fatalf("testdata/zonemap/glibc.txt:%d: malformed line %q", i+1, line)
		}
		n++
		var got []string
		for _, p := range scanZonemap(string(in)) {
			got = append(got, render(p.itu, p.ituSet)+":"+render(p.cq, p.cqSet))
		}
		if g := strings.Join(got, " "); g != want {
			t.Errorf("scanZonemap(%q) = %q, glibc %q", in, g, want)
		}
	}
	if n == 0 {
		t.Fatal("testdata/zonemap/glibc.txt has no inputs")
	}
}
