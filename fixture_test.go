package gabbi

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Readers for the TrustedQSL fixtures that testdata/tq8/generate.sh and
// testdata/tq5/generate.sh write. testdata/tq8/README.md describes the
// formats; testdata/tq8/converter.c is the other parser of the case format
// and the two must agree.

// fixtureVersions returns the TrustedQSL versions that fixtures are generated
// with.
func fixtureVersions() []string {
	return []string{"2.8.7", "2.8.8"}
}

// tq8Case is one testdata/tq8/cases/NAME.case file.
type tq8Case struct {
	Name    string
	Certs   []testCertFields
	Station Station
	ModeMap [][2]string
	// From and To are the date filter. Zero means open.
	From, To Date
	Seeds    [][2]string
	Runs     []tq8Run
}

// tq8Run is one converter pass of a tq8 case.
type tq8Run struct {
	ADIF               string
	AllowDupes, Commit bool
}

// caseFields splits s on spaces and tabs, as converter.c does.
func caseFields(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\t' })
}

// cutCaseField returns the first space- or tab-delimited token of s and the
// rest of s with its leading spaces and tabs removed.
func cutCaseField(s string) (string, string) {
	s = strings.TrimLeft(s, " \t")
	i := strings.IndexAny(s, " \t")
	if i < 0 {
		return s, ""
	}
	return s[:i], strings.TrimLeft(s[i:], " \t")
}

// loadTQ8Case parses testdata/tq8/cases/NAME.case.
func loadTQ8Case(t testing.TB, name string) tq8Case {
	t.Helper()
	path := "tq8/cases/" + name + ".case"
	c := tq8Case{Name: name}
	fail := func(n int, format string, args ...any) {
		t.Helper()
		t.Fatalf("testdata/%s:%d: %s", path, n, fmt.Sprintf(format, args...))
	}
	hasFilter := false
	hasCall, hasDXCC := false, false
	seen := map[string]bool{}
	for i, line := range strings.Split(string(readTestdata(t, path)), "\n") {
		n := i + 1
		line = strings.TrimRight(line, " \t\n\v\f\r")
		kw, rest := cutCaseField(line)
		if kw == "" || kw[0] == '#' {
			continue
		}
		switch kw {
		case "cert":
			f := caseFields(rest)
			if len(f) != 5 {
				fail(n, "cert wants CALL DXCC NOTBEFORE NOTAFTER SERIAL")
			}
			for _, d := range f[2:4] {
				if _, err := ParseDate(d); err != nil {
					fail(n, "cert date: %v", err)
				}
			}
			if _, err := strconv.ParseUint(f[1], 10, 31); err != nil {
				fail(n, "cert DXCC %q", f[1])
			}
			serial, err := strconv.ParseInt(f[4], 10, 64)
			if err != nil || serial <= 0 {
				fail(n, "cert SERIAL %q is not a positive number", f[4])
			}
			c.Certs = append(c.Certs, testCertFields{
				Callsign:     f[0],
				DXCC:         f[1],
				QSONotBefore: f[2],
				QSONotAfter:  f[3],
				Serial:       serial,
			})
		case "station":
			field, value := cutCaseField(rest)
			if field == "" || value == "" {
				fail(n, "station wants FIELD VALUE")
			}
			if seen[field] {
				fail(n, "station field %s repeated", field)
			}
			seen[field] = true
			atoi := func() int {
				v, err := strconv.Atoi(value)
				if err != nil || v < 0 {
					fail(n, "station %s %q is not a number", field, value)
				}
				return v
			}
			switch field {
			case "CALL":
				c.Station.Call, hasCall = value, true
			case "DXCC":
				c.Station.DXCC, hasDXCC = atoi(), true
			case "GRIDSQUARE":
				c.Station.GridSquare = value
			case "CQZ":
				c.Station.CQZ = atoi()
			case "ITUZ":
				c.Station.ITUZ = atoi()
			case "IOTA":
				c.Station.IOTA = value
			default:
				if c.Station.Fields == nil {
					c.Station.Fields = map[string]string{}
				}
				c.Station.Fields[field] = value
			}
		case "modemap":
			f := caseFields(rest)
			if len(f) != 2 {
				fail(n, "modemap wants ADIFMODE GABBIMODE")
			}
			c.ModeMap = append(c.ModeMap, [2]string{f[0], f[1]})
		case "filter":
			f := caseFields(rest)
			if len(f) != 2 {
				fail(n, "filter wants FROM TO")
			}
			if hasFilter {
				fail(n, "filter repeated")
			}
			hasFilter = true
			for j, dst := range []*Date{&c.From, &c.To} {
				if f[j] == "-" {
					continue
				}
				d, err := ParseDate(f[j])
				if err != nil {
					fail(n, "filter: %v", err)
				}
				*dst = d
			}
		case "seed":
			key, value, ok := strings.Cut(rest, "\t")
			if !ok || key == "" {
				fail(n, "seed wants KEY<TAB>VALUE")
			}
			c.Seeds = append(c.Seeds, [2]string{key, value})
		case "run":
			f := caseFields(rest)
			if len(f) != 3 {
				fail(n, "run wants ADIFFILE allowdupes=0|1 commit=0|1")
			}
			flag := func(tok, name string) bool {
				switch tok {
				case name + "=0":
					return false
				case name + "=1":
					return true
				}
				fail(n, "want %s=0 or %s=1, got %s", name, name, tok)
				return false
			}
			c.Runs = append(c.Runs, tq8Run{
				ADIF:       f[0],
				AllowDupes: flag(f[1], "allowdupes"),
				Commit:     flag(f[2], "commit"),
			})
		default:
			fail(n, "unknown directive %s", kw)
		}
	}
	if len(c.Certs) == 0 || len(c.Runs) == 0 {
		t.Fatalf("testdata/%s: a case needs at least one cert and one run", path)
	}
	if !hasCall || !hasDXCC {
		t.Fatalf("testdata/%s: a case needs station CALL and station DXCC", path)
	}
	return c
}

// adifFields are the ADIF fields that adifQSO maps into a QSO.
var adifFields = map[string]bool{
	"CALL": true, "BAND": true, "BAND_RX": true, "FREQ": true, "FREQ_RX": true,
	"MODE": true, "SUBMODE": true, "PROP_MODE": true, "SAT_NAME": true,
	"TIME_ON": true, "QSO_DATE": true,
}

// readADIFQSOs reads the ADIF file testdata/tq8/cases/NAME and fails the test
// on a field that adifQSO does not map, because TrustedQSL would read that
// field and go-gabbi would not.
func readADIFQSOs(t testing.TB, name string) []QSO {
	t.Helper()
	path := "tq8/cases/" + name
	qsos, err := parseADIFQSOs(readTestdata(t, path))
	if err != nil {
		t.Fatalf("testdata/%s: %v", path, err)
	}
	return qsos
}

// parseADIFQSOs parses ADIF text into QSOs.
func parseADIFQSOs(data []byte) ([]QSO, error) {
	if i := bytes.Index(bytes.ToLower(data), []byte("<eoh>")); i >= 0 {
		data = data[i+len("<eoh>"):]
	}
	var qsos []QSO
	rec := map[string]string{}
	for {
		lt := bytes.IndexByte(data, '<')
		if lt < 0 {
			break
		}
		data = data[lt+1:]
		gt := bytes.IndexByte(data, '>')
		if gt < 0 {
			return nil, errors.New("unterminated tag")
		}
		parts := strings.Split(string(data[:gt]), ":")
		data = data[gt+1:]
		field := strings.ToUpper(parts[0])
		if len(parts) == 1 {
			if field == "EOR" {
				qsos = append(qsos, adifQSO(rec))
				rec = map[string]string{}
			}
			continue
		}
		if len(parts) > 3 {
			return nil, fmt.Errorf("malformed tag <%s>", strings.Join(parts, ":"))
		}
		n, err := strconv.Atoi(parts[1])
		if err != nil || n < 0 || n > len(data) {
			return nil, fmt.Errorf("bad length in <%s>", strings.Join(parts, ":"))
		}
		if !adifFields[field] {
			return nil, fmt.Errorf("field %s is not mapped to a QSO field", field)
		}
		rec[field] = string(data[:n])
		data = data[n:]
	}
	return qsos, nil
}

func adifQSO(rec map[string]string) QSO {
	q := QSO{
		Call:     rec["CALL"],
		Band:     rec["BAND"],
		BandRX:   rec["BAND_RX"],
		Freq:     rec["FREQ"],
		FreqRX:   rec["FREQ_RX"],
		Mode:     rec["MODE"],
		Submode:  rec["SUBMODE"],
		PropMode: rec["PROP_MODE"],
		SatName:  rec["SAT_NAME"],
	}
	date, hasDate := rec["QSO_DATE"]
	tm, hasTime := rec["TIME_ON"]
	if len(tm) == 4 {
		tm += "00"
	}
	_, dateErr := time.Parse("20060102", date)
	_, timeErr := time.Parse("150405", tm)
	switch {
	case (hasDate && dateErr != nil) || (hasTime && timeErr != nil):
		// TrustedQSL rejects a date or time it cannot parse while it reads
		// the record (tqslconvert.cpp:1012-1023, 1212-1218). Year 0 is the
		// only invalid date a QSO can carry.
		q.Time = time.Date(0, time.January, 1, 0, 0, 0, 0, time.UTC)
	case hasDate && hasTime:
		q.Time, _ = time.Parse("20060102150405", date+tm)
	}
	return q
}

// fixtureEvent is one line of a .events file: a record of type Rec, or an
// error with Rec empty.
type fixtureEvent struct {
	Rec             string
	Code            int
	Message, Custom string
}

// unescapeFixture reverses converter.c's put_escaped.
func unescapeFixture(t testing.TB, s string) string {
	t.Helper()
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		i++
		if i == len(s) {
			t.Fatalf("trailing backslash in %q", s)
		}
		switch s[i] {
		case '\\':
			b.WriteByte('\\')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		default:
			t.Fatalf("unknown escape \\%c in %q", s[i], s)
		}
	}
	return b.String()
}

// fixtureLines returns the lines of testdata/tq8/VERSION/NAME.RUN.EXT.
func fixtureLines(t testing.TB, version, name string, run int, ext string) (string, []string) {
	t.Helper()
	path := filepath.ToSlash(filepath.Join("tq8", version, fmt.Sprintf("%s.%d.%s", name, run, ext)))
	s := string(readTestdata(t, path))
	if s == "" {
		return path, nil
	}
	if !strings.HasSuffix(s, "\n") {
		t.Fatalf("testdata/%s: no final newline", path)
	}
	return path, strings.Split(strings.TrimSuffix(s, "\n"), "\n")
}

// readEvents reads testdata/tq8/VERSION/NAME.RUN.events.
func readEvents(t testing.TB, version, name string, run int) []fixtureEvent {
	t.Helper()
	path, lines := fixtureLines(t, version, name, run, "events")
	var events []fixtureEvent
	for i, line := range lines {
		if typ, ok := strings.CutPrefix(line, "REC "); ok && typ != "" {
			events = append(events, fixtureEvent{Rec: typ})
			continue
		}
		rest, ok := strings.CutPrefix(line, "ERR ")
		f := strings.Split(rest, "\t")
		if !ok || len(f) != 3 {
			t.Fatalf("testdata/%s:%d: malformed event %q", path, i+1, line)
		}
		code, err := strconv.Atoi(f[0])
		if err != nil {
			t.Fatalf("testdata/%s:%d: bad code %q", path, i+1, f[0])
		}
		events = append(events, fixtureEvent{
			Code:    code,
			Message: unescapeFixture(t, f[1]),
			Custom:  unescapeFixture(t, f[2]),
		})
	}
	return events
}

// readDB reads testdata/tq8/VERSION/NAME.RUN.db.
func readDB(t testing.TB, version, name string, run int) map[string]string {
	t.Helper()
	path, lines := fixtureLines(t, version, name, run, "db")
	db := map[string]string{}
	for i, line := range lines {
		f := strings.Split(line, "\t")
		if len(f) != 2 {
			t.Fatalf("testdata/%s:%d: malformed row %q", path, i+1, line)
		}
		key := unescapeFixture(t, f[0])
		if _, dup := db[key]; dup {
			t.Fatalf("testdata/%s:%d: key %q repeated", path, i+1, key)
		}
		db[key] = unescapeFixture(t, f[1])
	}
	return db
}

// loadTQ5Case parses testdata/tq5/cases/NAME.case into a Request. The
// signer is not set.
func loadTQ5Case(t testing.TB, name string) Request {
	t.Helper()
	path := "tq5/cases/" + name + ".case"
	fail := func(n int, format string, args ...any) {
		t.Helper()
		t.Fatalf("testdata/%s:%d: %s", path, n, fmt.Sprintf(format, args...))
	}
	var r Request
	seen := map[string]bool{}
	for i, line := range strings.Split(string(readTestdata(t, path)), "\n") {
		n := i + 1
		line = strings.TrimRight(line, " \t\n\v\f\r")
		key, value := cutCaseField(line)
		if key == "" || key[0] == '#' {
			continue
		}
		if seen[key] {
			fail(n, "key %s repeated", key)
		}
		seen[key] = true
		date := func() Date {
			if value == "-" {
				return Date{}
			}
			d, err := ParseDate(value)
			if err != nil {
				fail(n, "%s: %v", key, err)
			}
			return d
		}
		switch key {
		case "kind":
			switch value {
			case "new":
				r.Kind = NewRequest
			case "renewal":
				r.Kind = Renewal
			case "additional":
				r.Kind = Additional
			default:
				fail(n, "kind %q", value)
			}
		case "callsign":
			r.Callsign = value
		case "name":
			r.Name = value
		case "email":
			r.Email = value
		case "address1":
			r.Address1 = value
		case "address2":
			r.Address2 = value
		case "city":
			r.City = value
		case "state":
			r.State = value
		case "postal":
			r.Postal = value
		case "country":
			r.Country = value
		case "dxcc":
			v, err := strconv.Atoi(value)
			if err != nil || v < 0 {
				fail(n, "dxcc %q", value)
			}
			r.DXCC = v
		case "notbefore":
			r.QSONotBefore = date()
		case "notafter":
			r.QSONotAfter = date()
		default:
			fail(n, "unknown key %s", key)
		}
	}
	for _, key := range []string{"kind", "callsign", "name", "email", "address1", "address2", "city", "state", "postal", "country", "dxcc", "notbefore", "notafter"} {
		if !seen[key] {
			t.Fatalf("testdata/%s: missing key %s", path, key)
		}
	}
	return r
}

func TestLoadTQ5Case(t *testing.T) {
	got := loadTQ5Case(t, "open-ended")
	want := Request{
		Kind: NewRequest, Callsign: "KF0TST", Name: "John Q Public", Email: "john@example.org",
		Address1: "1 Main Street", City: "Dona Ana", State: "NM", Postal: "88001", Country: "USA",
		DXCC: 291, QSONotBefore: Date{2020, time.May, 14},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("loadTQ5Case:\n got %+v\nwant %+v", got, want)
	}
}

func TestLoadTQ8Case(t *testing.T) {
	got := loadTQ8Case(t, "selftest/basic")
	want := tq8Case{
		Name: "selftest/basic",
		Certs: []testCertFields{
			{Callsign: "KF0TST", DXCC: "291", QSONotBefore: "2020-01-01", QSONotAfter: "2025-12-31", Serial: 12345},
			{Callsign: "KF0TST", DXCC: "291", QSONotBefore: "2026-01-01", QSONotAfter: "2035-12-31", Serial: 12346},
		},
		Station: Station{
			Call:       "KF0TST",
			DXCC:       291,
			GridSquare: "EM10,EM11",
			CQZ:        4,
			ITUZ:       7,
			IOTA:       "NA-001",
			Fields:     map[string]string{"US_STATE": "TX", "US_COUNTY": "Travis"},
		},
		ModeMap: [][2]string{{"CW", "SSB"}, {"SSB", "DATA"}},
		From:    Date{2025, time.January, 1},
		Seeds:   [][2]string{{"KF0TST20MW1AW14.250CW2026-11-0115:30:00Z", "CQZ: 4, GRIDSQUARE: EM10DH"}},
		Runs: []tq8Run{
			{ADIF: "basic.adi", Commit: true},
			{ADIF: "basic.adi", AllowDupes: true},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("loadTQ8Case:\n got %+v\nwant %+v", got, want)
	}
}

func TestReadADIFQSOs(t *testing.T) {
	got := readADIFQSOs(t, "selftest/basic.adi")
	want := []QSO{
		{
			Call: "W1AW", Band: "20M", Mode: "MFSK", Submode: "FT4", Freq: "14.080",
			Time: time.Date(2026, time.November, 1, 15, 30, 42, 0, time.UTC),
		},
		{
			Call: "K1ABC", BandRX: "2M", FreqRX: "145.950", PropMode: "SAT", SatName: "AO-07", Mode: "FM",
			Time: time.Date(2026, time.November, 2, 9, 15, 0, 0, time.UTC),
		},
		{Call: "N1BAD", Time: time.Date(0, time.January, 1, 0, 0, 0, 0, time.UTC)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("readADIFQSOs:\n got %+v\nwant %+v", got, want)
	}
}

func TestParseADIFQSOsRejects(t *testing.T) {
	for _, tc := range []struct{ name, in, want string }{
		{"unmapped field", "<EOH><CALL:4>W1AW <RST_SENT:3>599 <EOR>", "RST_SENT"},
		{"unmapped field in lower case", "<eoh><call:4>W1AW <my_gridsquare:4>EM10 <eor>", "MY_GRIDSQUARE"},
		{"unterminated tag", "<EOH><CALL:4", "unterminated"},
		{"bad length", "<EOH><CALL:99>W1AW <EOR>", "bad length"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseADIFQSOs([]byte(tc.in))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("parseADIFQSOs(%q) error = %v, want one naming %q", tc.in, err, tc.want)
			}
		})
	}
}

func TestReadEvents(t *testing.T) {
	got := readEvents(t, "cases/selftest", "basic", 1)
	want := []fixtureEvent{
		{Rec: "IDENT"},
		{Rec: "tCERT"},
		{Code: 23, Message: "Certificate not initialized for signing"},
		{Rec: "tCONTACT"},
		{Code: 46, Message: "line one\nline two", Custom: "CQZ|4|5 \\ a\ttab"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("readEvents:\n got %+v\nwant %+v", got, want)
	}
}

func TestReadDB(t *testing.T) {
	got := readDB(t, "cases/selftest", "basic", 1)
	want := map[string]string{
		"KEY\tA": "CQZ: 4, GRIDSQUARE: EM10DH",
		"KEY B":  "back\\slash\r",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("readDB:\n got %q\nwant %q", got, want)
	}
}

// TestFixturesParse checks that every case has generated output for every
// fixture version and that the readers accept it.
func TestFixturesParse(t *testing.T) {
	tq8, err := filepath.Glob(filepath.Join("testdata", "tq8", "cases", "*.case"))
	if err != nil || len(tq8) == 0 {
		t.Fatalf("no tq8 cases: %v", err)
	}
	tq5, err := filepath.Glob(filepath.Join("testdata", "tq5", "cases", "*.case"))
	if err != nil || len(tq5) == 0 {
		t.Fatalf("no tq5 cases: %v", err)
	}
	for _, version := range fixtureVersions() {
		t.Run(version, func(t *testing.T) {
			for _, path := range tq8 {
				name := strings.TrimSuffix(filepath.Base(path), ".case")
				c := loadTQ8Case(t, name)
				for run := range len(c.Runs) {
					readEvents(t, version, name, run+1)
					readDB(t, version, name, run+1)
					readTestdata(t, fmt.Sprintf("tq8/%s/%s.%d.gabbi", version, name, run+1))
				}
			}
			for _, path := range tq5 {
				name := strings.TrimSuffix(filepath.Base(path), ".case")
				readTestdata(t, fmt.Sprintf("tq5/%s/%s.tq5", version, name))
			}
			readTestdata(t, "tq5/"+version+"/signer.pem")
		})
	}
}

func TestNewTestCertSerial(t *testing.T) {
	pki := newTestPKI(t)
	f := defaultTestCertFields()
	f.Serial = 12346
	got := newTestCert(t, pki.Inter, pki.InterKey, pki.Key.Public(), f).SerialNumber
	if got.Cmp(big.NewInt(12346)) != 0 {
		t.Errorf("Serial 12346: SerialNumber = %v", got)
	}
	f.Serial = 0
	got = newTestCert(t, pki.Inter, pki.InterKey, pki.Key.Public(), f).SerialNumber
	if got.Sign() <= 0 {
		t.Errorf("Serial 0: SerialNumber = %v, want a random positive serial", got)
	}
}

// caseNames returns the names of the testdata/DIR/cases/*.case files.
func caseNames(t testing.TB, dir string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join("testdata", dir, "cases", "*.case"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no %s cases: %v", dir, err)
	}
	names := make([]string, len(paths))
	for i, p := range paths {
		names[i] = strings.TrimSuffix(filepath.Base(p), ".case")
	}
	return names
}

// TestFixtureVersionsAgree checks that TrustedQSL 2.8.7 and 2.8.8 produce the
// same output for every case. The event and database files must be
// byte-identical. Records and requests must match field by field, except the
// version strings, certificates and signatures, which differ between runs
// because every run generates new keys. CSRs must have the same subject and
// signature algorithm.
func TestFixtureVersionsAgree(t *testing.T) {
	versions := fixtureVersions()
	if len(versions) != 2 {
		t.Fatalf("fixtureVersions = %v, want two versions", versions)
	}
	a, b := versions[0], versions[1]
	maskVersion := func(s string) string {
		for _, v := range versions {
			s = strings.ReplaceAll(s, "Lib: V"+v, "Lib: V<ver>")
			s = strings.ReplaceAll(s, "TQSL: "+v, "TQSL: <ver>")
		}
		return s
	}
	t.Run("tq8", func(t *testing.T) {
		for _, name := range caseNames(t, "tq8") {
			c := loadTQ8Case(t, name)
			for run := 1; run <= len(c.Runs); run++ {
				id := fmt.Sprintf("%s.%d", name, run)
				for _, ext := range []string{"events", "db"} {
					pa := fmt.Sprintf("tq8/%s/%s.%s", a, id, ext)
					pb := fmt.Sprintf("tq8/%s/%s.%s", b, id, ext)
					if !bytes.Equal(readTestdata(t, pa), readTestdata(t, pb)) {
						t.Errorf("%s differs from %s", pa, pb)
					}
				}
				ra := parseGAbbI(t, readTestdata(t, fmt.Sprintf("tq8/%s/%s.gabbi", a, id)))
				rb := parseGAbbI(t, readTestdata(t, fmt.Sprintf("tq8/%s/%s.gabbi", b, id)))
				if !equalMaskedRecords(ra, rb, maskVersion) {
					t.Errorf("%s.gabbi differs between %s and %s", id, a, b)
				}
			}
		}
	})
	t.Run("tq5", func(t *testing.T) {
		for _, name := range caseNames(t, "tq5") {
			fa := readRequestFields(t, readTestdata(t, fmt.Sprintf("tq5/%s/%s.tq5", a, name)))
			fb := readRequestFields(t, readTestdata(t, fmt.Sprintf("tq5/%s/%s.tq5", b, name)))
			if len(fa) != len(fb) {
				t.Errorf("%s.tq5: %d fields in %s, %d in %s", name, len(fa), a, len(fb), b)
				continue
			}
			for i := range fa {
				x, y := fa[i], fb[i]
				switch x.name {
				case "TQSL_CRQ_REQUEST":
					// The keys differ between runs, so compare the subject and
					// the signature algorithm instead of the whole CSR.
					ca, _ := parseRequestCSR(t, fa)
					cb, _ := parseRequestCSR(t, fb)
					if !bytes.Equal(ca.RawSubject, cb.RawSubject) {
						t.Errorf("%s.tq5 CSR subject differs between %s and %s:\n%s: %q\n%s: %q", name, a, b, a, ca.RawSubject, b, cb.RawSubject)
					}
					if ca.SignatureAlgorithm != cb.SignatureAlgorithm {
						t.Errorf("%s.tq5 CSR signature algorithm: %v in %s, %v in %s", name, ca.SignatureAlgorithm, a, cb.SignatureAlgorithm, b)
					}
					y.value = x.value
				case "TQSL_CRQ_SIGNATURE":
					y.value = x.value
				case "TQSL_IDENT":
					x.value, y.value = maskVersion(x.value), maskVersion(y.value)
				}
				if x != y {
					t.Errorf("%s.tq5 field %d: %s %q in %s, %s %q in %s", name, i, fa[i].name, fa[i].value, a, fb[i].name, fb[i].value, b)
				}
			}
		}
	})
}

// equalMaskedRecords compares two GAbbI record lists. The values of
// CERTIFICATE and signature fields are not compared, and mask is applied to
// the ident.
func equalMaskedRecords(a, b []gRecord, mask func(string) string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Type != b[i].Type || len(a[i].Fields) != len(b[i].Fields) {
			return false
		}
		for j, x := range a[i].Fields {
			y := b[i].Fields[j]
			if x.name != y.name || x.typ != y.typ {
				return false
			}
			switch {
			case x.name == "CERTIFICATE", strings.HasPrefix(x.name, "SIGN_"):
			case x.name == "TQSL_IDENT":
				if mask(x.value) != mask(y.value) {
					return false
				}
			case x.value != y.value:
				return false
			}
		}
	}
	return true
}
