package gabbi

import (
	"bytes"
	"cmp"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// Line numbers in comments refer to testdata/config-11.35.xml, which is
// TrustedQSL's src/config.xml, and to TrustedQSL's src/location.cpp at HEAD
// 9b30153.

// testConfigs are the configurations every station test runs against.
var testConfigs = []string{"config-11.34.tq6", "config-11.35.xml"}

// usStation is a valid US station in Travis County, Texas.
func usStation() Station {
	return Station{
		Call:       "KF0TST",
		DXCC:       291, // config.xml:579
		GridSquare: "EM10dh",
		ITUZ:       7, // TX zonemap 07:04, config.xml:7497
		CQZ:        4,
		// The map's order is irrelevant: page order decides.
		Fields: map[string]string{"US_COUNTY": "Travis", "US_STATE": "TX"},
	}
}

func TestValidateStationRejectsNUL(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, tc := range []struct {
		name string
		set  func(*Station)
	}{
		{"GRIDSQUARE", func(s *Station) { s.GridSquare = "EM10\x00dh" }},
		{"IOTA", func(s *Station) { s.IOTA = "NA-001\x00" }},
		{"US_COUNTY", func(s *Station) { s.Fields["US_COUNTY"] = "Travis\x00" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := usStation()
			tc.set(&st)
			err := cfg.ValidateStation(st)
			if !errors.Is(err, ErrInvalidStation) || !strings.Contains(err.Error(), tc.name) {
				t.Fatalf("ValidateStation: %v, want invalid field %s", err, tc.name)
			}
		})
	}
}

func fieldNames(fs []stationField) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.name
	}
	return out
}

func fieldValues(fs []stationField) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = f.value
	}
	return out
}

func TestStationFieldsOrder(t *testing.T) {
	for _, name := range testConfigs {
		t.Run(name, func(t *testing.T) {
			cfg := loadTestConfig(t, name)
			st := usStation()
			if err := cfg.ValidateStation(st); err != nil {
				t.Fatalf("ValidateStation: %v", err)
			}
			fs, _, err := cfg.stationFields(st)
			if err != nil {
				t.Fatalf("stationFields: %v", err)
			}
			// Page 1 is CALL DXCC GRIDSQUARE ITUZ CQZ IOTA ZERR
			// (config.xml:7514-7522); page 2 (dependency 291) is US_STATE
			// US_COUNTY US_PARK ZERR (config.xml:7523-7528). IOTA and
			// US_PARK are empty and ZERR is never output
			// (location.cpp:3717-3718).
			wantNames := []string{"CALL", "DXCC", "GRIDSQUARE", "ITUZ", "CQZ", "US_STATE", "US_COUNTY"}
			// The editor passes the grid through tqsl_verifyGridFormat, which
			// uppercases it, and stores the result (apps/tqslwiz.cpp:1056-1061,
			// 1137-1141).
			wantValues := []string{"KF0TST", "291", "EM10DH", "7", "4", "TX", "Travis"}
			if got := fieldNames(fs); !reflect.DeepEqual(got, wantNames) {
				t.Errorf("names = %q, want %q", got, wantNames)
			}
			if got := fieldValues(fs); !reflect.DeepEqual(got, wantValues) {
				t.Errorf("values = %q, want %q", got, wantValues)
			}
		})
	}
}

func TestStationFieldsCanonical(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	st := usStation()
	st.Call = "kf0tst"
	st.IOTA = "na-001"
	// tqsl_setLocationField matches list items ignoring case and stores the
	// item's text (location.cpp:4146-4148).
	st.Fields = map[string]string{"US_STATE": "tx", "US_COUNTY": "TRAVIS"}
	if err := cfg.ValidateStation(st); err != nil {
		t.Fatalf("ValidateStation: %v", err)
	}
	fs, _, err := cfg.stationFields(st)
	if err != nil {
		t.Fatalf("stationFields: %v", err)
	}
	got := fieldValues(fs)
	// IOTA has flags 1, UPPER (config.xml:1317), and the editor does not trim
	// it (apps/tqslwiz.cpp:1150-1157), so " na-001 " is rejected; see
	// TestValidateStationIOTA.
	want := []string{"KF0TST", "291", "EM10DH", "7", "4", "NA-001", "TX", "Travis"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("values = %q, want %q", got, want)
	}
}

func TestStationFieldsCanada(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	st := Station{
		Call:   "VE3TST",
		DXCC:   1, // config.xml:296
		ITUZ:   4, // ON zonemap 03:04,04:04, config.xml:723
		Fields: map[string]string{"CA_PROVINCE": "ON"},
	}
	if err := cfg.ValidateStation(st); err != nil {
		t.Fatalf("ValidateStation: %v", err)
	}
	// Page 4 (dependency 1) is CA_PROVINCE CA_US_PARK ZERR
	// (config.xml:7535-7539).
	fs, _, err := cfg.stationFields(st)
	if err != nil {
		t.Fatalf("stationFields: %v", err)
	}
	got := fieldNames(fs)
	want := []string{"CALL", "DXCC", "ITUZ", "CA_PROVINCE"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("names = %q, want %q", got, want)
	}
}

func TestStationUnsetZonesOmitted(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	st := usStation()
	st.CQZ, st.ITUZ = 0, 0
	if err := cfg.ValidateStation(st); err != nil {
		t.Fatalf("ValidateStation: %v", err)
	}
	// Unset CQZ/ITUZ select the [None] item, whose text is empty, so they
	// are left out (knowledge.md §10.1; location.cpp:3733-3734).
	fs, _, err := cfg.stationFields(st)
	if err != nil {
		t.Fatalf("stationFields: %v", err)
	}
	for _, f := range fs {
		if f.name == "CQZ" || f.name == "ITUZ" {
			t.Errorf("unset %s present with value %q", f.name, f.value)
		}
	}
}

func TestStationUnknownField(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, tc := range []struct {
		name, key string
	}{
		{"misspelled", "US_STAET"},
		{"typed GRIDSQUARE", "GRIDSQUARE"},
		{"typed CALL", "CALL"},
		{"typed DXCC", "DXCC"},
		{"typed ITUZ", "ITUZ"},
		{"typed CQZ", "CQZ"},
		{"typed IOTA", "IOTA"},
		// ZERR is a BADZONE field (config.xml:7511), never set or output.
		{"badzone", "ZERR"},
		// CA_PROVINCE is only on page 4, DXCC 1 (config.xml:7535).
		{"other entity", "CA_PROVINCE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := usStation()
			st.Fields = map[string]string{tc.key: "x"}
			err := cfg.ValidateStation(st)
			if !errors.Is(err, ErrInvalidStation) {
				t.Fatalf("err = %v, want ErrInvalidStation", err)
			}
			if !strings.Contains(err.Error(), tc.key) {
				t.Errorf("err = %q, does not name %s", err, tc.key)
			}
		})
	}
}

func TestValidateStation(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	for _, tc := range []struct {
		name    string
		edit    func(*Station)
		field   string // "" means valid
		message string // exact text the error must contain, if any
	}{
		{
			// Travis is under dependency TX (config.xml:5899,6126);
			// TX is under 291 (config.xml:7455,7497).
			name: "travis tx",
			edit: func(*Station) {},
		},
		{
			// CT's county list starts at config.xml:3612 and has no
			// Travis; CT zonemap 08:05 (config.xml:7461).
			name:  "travis ct",
			edit:  func(s *Station) { s.Fields["US_STATE"] = "CT"; s.ITUZ, s.CQZ = 8, 5 },
			field: "US_COUNTY",
		},
		{
			name:  "state not in list",
			edit:  func(s *Station) { s.Fields["US_STATE"] = "ZZ" },
			field: "US_STATE",
		},
		{
			// CQZ upper="40" (config.xml:784).
			name:  "cqz 41",
			edit:  func(s *Station) { s.CQZ = 41 },
			field: "CQZ",
		},
		{
			name:  "cqz negative",
			edit:  func(s *Station) { s.CQZ = -1 },
			field: "CQZ",
		},
		{
			// ITUZ upper="90" (config.xml:1318).
			name:  "ituz 91",
			edit:  func(s *Station) { s.ITUZ = 91 },
			field: "ITUZ",
		},
		{
			// US_STATE is on pages for DXCC 291, 6 and 110 only
			// (config.xml:7523-7550); CANADA is 1 (config.xml:296).
			name: "us state in canada",
			edit: func(s *Station) {
				s.DXCC = 1
				s.ITUZ, s.CQZ = 0, 0
				s.Fields = map[string]string{"US_STATE": "TX"}
			},
			field: "US_STATE",
		},
		{
			name:  "unknown dxcc",
			edit:  func(s *Station) { s.DXCC = 99999 },
			field: "DXCC",
		},
		{
			name:  "no dxcc",
			edit:  func(s *Station) { s.DXCC = 0 },
			field: "DXCC",
		},
		{
			name:  "no call",
			edit:  func(s *Station) { s.Call = "" },
			field: "CALL",
		},
		{
			// Same rules as a QSO call (tqslconvert.cpp:2234-2281).
			name:  "bad call",
			edit:  func(s *Station) { s.Call = "W1AW/" },
			field: "CALL",
		},
		{
			// TX zonemap 07:04 (config.xml:7497); the US entity map
			// (config.xml:579) has 08:05, so only the state fails.
			// Message: location.cpp:1769.
			name:    "zone not in state map",
			edit:    func(s *Station) { s.ITUZ, s.CQZ = 8, 5 },
			field:   "CQZ/ITUZ",
			message: "Invalid zone selections for state",
		},
		{
			// 0 is a wildcard in inMap (location.cpp:1701-1702).
			name: "zone wildcard",
			edit: func(s *Station) { s.ITUZ, s.CQZ = 7, 0 },
		},
		{
			// 61:31 is Hawaii (config.xml:7453), not in the 291 map
			// (config.xml:579). The entity check fails, but the text is
			// the primary subdivision's, because get_primary_sub
			// overwrites zone_error (location.cpp:2133,2144,1785).
			name: "entity fails, state text",
			edit: func(s *Station) {
				s.ITUZ, s.CQZ = 61, 31
				s.Fields = map[string]string{}
			},
			field:   "CQZ/ITUZ",
			message: "Invalid zone selections for state",
		},
		{
			// AFGHANISTAN zonemap 40:21 (config.xml:298), no
			// subdivision page, so the entity text stays
			// (location.cpp:2133).
			name: "entity only",
			edit: func(s *Station) {
				s.DXCC = 3
				s.ITUZ, s.CQZ = 1, 1
				s.Fields = nil
			},
			field:   "CQZ/ITUZ",
			message: "Invalid zone selections for DXCC entity",
		},
		{
			// ON zonemap 03:04,04:04 (config.xml:723); 02:03 is in the
			// CANADA map (config.xml:296) but not ON's. Message:
			// location.cpp:1770.
			name: "province",
			edit: func(s *Station) {
				s.Call = "VE3TST"
				s.DXCC = 1
				s.ITUZ, s.CQZ = 2, 3
				s.Fields = map[string]string{"CA_PROVINCE": "ON"}
			},
			field:   "CQZ/ITUZ",
			message: "Invalid zone selections for province",
		},
		{
			// Deleted entities are accepted: ABU AIL ISLANDS, deleted="1"
			// zonemap 39:21 (config.xml:297). The certificate check
			// decides whether one may be used.
			name: "deleted entity",
			edit: func(s *Station) {
				s.DXCC = 2
				s.ITUZ, s.CQZ = 39, 21
				s.Fields = nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := usStation()
			tc.edit(&st)
			err := cfg.ValidateStation(st)
			if tc.field == "" {
				if err != nil {
					t.Fatalf("ValidateStation: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrInvalidStation) {
				t.Fatalf("err = %v, want ErrInvalidStation", err)
			}
			if !strings.Contains(err.Error(), tc.field) {
				t.Errorf("err = %q, does not name %s", err, tc.field)
			}
			if tc.message != "" && !strings.Contains(err.Error(), tc.message) {
				t.Errorf("err = %q, want it to contain %q", err, tc.message)
			}
		})
	}
}

func FuzzValidateStation(f *testing.F) {
	cfg := loadTestConfig(f, "config-11.35.xml")
	f.Add("KF0TST", 291, "EM10dh", 7, 4, "", "US_STATE", "TX", "US_COUNTY", "Travis")
	f.Add("KF0TST", 291, "em10, EM11dh55,", 0, 0, "na-001", "", "", "", "")
	f.Add("VE3TST", 1, "", 0, 0, "na-001", "CA_PROVINCE", "on", "CA_US_PARK", "x")
	f.Add("", 0, "", -1, 99, "", "", "", "ZERR", "")
	f.Fuzz(func(t *testing.T, call string, dxcc int, grid string, ituz, cqz int, iota, k1, v1, k2, v2 string) {
		st := Station{Call: call, DXCC: dxcc, GridSquare: grid, ITUZ: ituz, CQZ: cqz, IOTA: iota,
			Fields: map[string]string{k1: v1, k2: v2}}
		err := cfg.ValidateStation(st)
		if err != nil && !errors.Is(err, ErrInvalidStation) {
			t.Fatalf("err = %v, not ErrInvalidStation", err)
		}
		fs, _, ferr := cfg.stationFields(st)
		if (err == nil) != (ferr == nil) || (err != nil && err.Error() != ferr.Error()) {
			t.Fatalf("ValidateStation = %v, stationFields = %v", err, ferr)
		}
		if err == nil && (len(fs) < 2 || fs[0].name != "CALL" || fs[1].name != "DXCC") {
			t.Fatalf("valid station gives %v", fs)
		}
	})
}

// gridValue returns the stored GRIDSQUARE of st, or "" when it has none.
func gridValue(t *testing.T, cfg *Config, st Station) (string, error) {
	t.Helper()
	fs, _, err := cfg.stationFields(st)
	if err != nil {
		return "", err
	}
	for _, f := range fs {
		if f.name == "GRIDSQUARE" {
			return f.value, nil
		}
	}
	return "", nil
}

// wantStationError checks that err wraps ErrInvalidStation for field with
// exactly msg.
func wantStationError(t *testing.T, err error, field, msg string) {
	t.Helper()
	var se *stationError
	if !errors.Is(err, ErrInvalidStation) || !errors.As(err, &se) {
		t.Fatalf("err = %v, want an invalid station error", err)
	}
	if se.field != field || se.msg != msg {
		t.Errorf("err field %q msg %q, want field %q msg %q", se.field, se.msg, field, msg)
	}
}

// TestValidateStationGrid follows the station editor's grid handling:
// tqslwiz.cpp:1038-1141 splits the text on commas (wxStringTokenizer in
// wxTOKEN_RET_EMPTY mode: empty tokens in the middle are kept, empty ones at
// the end are dropped), trims each token, passes it to tqsl_verifyGridFormat
// (location.cpp:628-691) with twelve set only when there is one token, and
// stores the returned text joined with commas. That function uppercases,
// trims and cuts the token to 12 characters (one token) or 6 (a list) before
// it checks the length, so the cut text is what gets stored. The library
// rejects a longer token instead of cutting it.
func TestValidateStationGrid(t *testing.T) {
	for _, name := range testConfigs {
		cfg := loadTestConfig(t, name)
		for _, tc := range []struct {
			name, grid string
			want       string // stored value; "" with msg set means rejected
			msg        string // editor message for the first bad token
		}{
			{name: "field and square", grid: "em10", want: "EM10"},
			{name: "subsquare", grid: "EM10dh", want: "EM10DH"},
			{name: "field only", grid: "em", want: "EM"},
			{name: "eight", grid: "EM10DH55", want: "EM10DH55"},
			{name: "twelve", grid: "em10dh55aa00", want: "EM10DH55AA00"},
			{name: "list", grid: "EM10,EM11", want: "EM10,EM11"},
			{name: "list tokens trimmed", grid: "em10 ,\tem11", want: "EM10,EM11"},
			{name: "single trimmed", grid: " em10 ", want: "EM10"},
			// One trailing comma, or several, leaves one token, so the
			// twelve-character limit applies (wxWidgets 3.2 src/common/tokenzr.cpp,
			// DoHasMoreTokens).
			{name: "trailing comma", grid: "EM10,", want: "EM10"},
			{name: "trailing commas", grid: "em10dh55,,", want: "EM10DH55"},
			{name: "list members at six", grid: "EM10DH,em11dh", want: "EM10DH,EM11DH"},
			// tqsl_verifyGridFormat cuts a token to 12 characters (one grid) or 6
			// (a list) before it checks it (location.cpp:635-638), and the editor
			// stores the cut text (apps/tqslwiz.cpp:1137-1141). The library rejects a
			// longer token, so what the user typed is what gets signed.
			// The editor would store EM10DH55AA00.
			{name: "single over twelve", grid: "EM10DH55AA00XX", msg: "EM10DH55AA00XX: Invalid Gridsquare Format"},
			// The editor would store EM10DH,EM11.
			{name: "list over six", grid: "EM10DH55,EM11", msg: "EM10DH55: Invalid Gridsquare Format"},
			// The editor would store EM10DH,EM11.
			{name: "list over six by one", grid: "EM10DH1,EM11", msg: "EM10DH1: Invalid Gridsquare Format"},
			// The cut falls before the non-ASCII bytes, so the editor would
			// accept this and store EM10DH,EM11.
			{name: "list over six non-ASCII", grid: "EM10DH\u00e9,EM11", msg: "EM10DH\u00e9: Invalid Gridsquare Format"},
			// The editor would store EM10,EM10DH.
			{name: "list over six long token", grid: "EM10,EM10DH5A5A", msg: "EM10DH5A5A: Invalid Gridsquare Format"},
			// 27 is the GRIDSQUARE len (config.xml:1316); the editor sends
			// longer text to tqsl_setLocationFieldCharData, which cuts it
			// (location.cpp:2718). The library rejects it instead.
			{name: "list at len", grid: "AA00AA,AA00AA,AA00AA,AA00AA", want: "AA00AA,AA00AA,AA00AA,AA00AA"},
			{name: "list over len", grid: "AA00AA,AA00AA,AA00AA,AA00,AA", msg: "grid list is 28 characters, longer than the 27 the field holds"},

			{name: "markup", grid: "hello<eor>", msg: "hello<eor>: Invalid Grid Square"},
			{name: "field out of range", grid: "ZZ00", msg: "ZZ00: Invalid Grid Field"},
			{name: "second field letter", grid: "EZ00", msg: "EZ00: Invalid Grid Field"},
			{name: "square", grid: "EMA0", msg: "EMA0: Invalid Grid Square"},
			{name: "square digit", grid: "EM1A", msg: "EM1A: Invalid Grid Subsquare"},
			{name: "subsquare range", grid: "EM10DY", msg: "EM10DY: Invalid Grid Subsquare"},
			{name: "subsquare digit", grid: "EM10D1", msg: "EM10D1: Invalid Grid Subsquare"},
			{name: "sub-subsquare", grid: "EM10DH5A", msg: "EM10DH5A: Invalid Grid Sub-subsquare"},
			{name: "three characters", grid: "EM1", msg: "EM1: Invalid Gridsquare Format"},
			{name: "inner space", grid: "EM10 dh", msg: "EM10 dh: Invalid Gridsquare Format"},
			{name: "seven characters", grid: "EM10dh1", msg: "EM10dh1: Invalid Gridsquare Format"},
			{name: "spaces only", grid: "   ", msg: ": Invalid Gridsquare Format"},
			{name: "one letter", grid: "E", msg: "E: Invalid Gridsquare Format"},
			// The bytes of \u00e9 are not letters or digits.
			{name: "non-ASCII", grid: "\u00e910", msg: "\u00e910: Invalid Grid Field"},
			{name: "non-ASCII length", grid: "EM1\u00e9", msg: "EM1\u00e9: Invalid Gridsquare Format"},
			{name: "bad token in list", grid: "EM10,hello!", msg: "hello!: Invalid Grid Square"},
			{name: "first bad token wins", grid: "EM10,ZZ,EM1", msg: "ZZ: Invalid Grid Field"},
			{name: "list token short", grid: "EM10,EM1", msg: "EM1: Invalid Gridsquare Format"},
			{name: "empty token", grid: "EM10,,EM11", msg: ": Invalid Gridsquare Format"},
			{name: "leading comma", grid: ",EM10", msg: ": Invalid Gridsquare Format"},
			{name: "only comma", grid: ",", msg: ": Invalid Gridsquare Format"},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				st := usStation()
				st.GridSquare = tc.grid
				got, err := gridValue(t, cfg, st)
				if tc.msg != "" {
					if err == nil {
						t.Fatalf("grid %q stored as %q, want an error", tc.grid, got)
					}
					wantStationError(t, err, "GRIDSQUARE", tc.msg)
					if verr := cfg.ValidateStation(st); verr == nil || verr.Error() != err.Error() {
						t.Errorf("ValidateStation = %v, stationFields = %v", verr, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("grid %q: %v", tc.grid, err)
				}
				if got != tc.want {
					t.Errorf("grid %q stored as %q, want %q", tc.grid, got, tc.want)
				}
			})
		}
	}
}

// TestValidateStationIOTA follows tqslwiz.cpp:1150-1169: the editor
// uppercases, needs 6 characters, a prefix from AF- AN- AS- EU- NA- OC- SA-,
// and a last three characters that wxString::ToLong accepts. It does not
// trim. ToLong is wxStrtol with base 10 and must consume the whole string
// (wxWidgets src/common/string.cpp, WX_STRING_TO_X_TYPE_END), so it takes
// leading white space and one sign as well as digits. The library takes
// ASCII digits only; the "sign", "plus" and "padding" rows record that
// difference.
func TestValidateStationIOTA(t *testing.T) {
	for _, name := range testConfigs {
		cfg := loadTestConfig(t, name)
		for _, tc := range []struct {
			name, iota, want, msg string
		}{
			{name: "lower case", iota: "na-001", want: "NA-001"},
			{name: "upper case", iota: "EU-123", want: "EU-123"},
			{name: "every prefix AF", iota: "AF-001", want: "AF-001"},
			{name: "every prefix AN", iota: "AN-001", want: "AN-001"},
			{name: "every prefix AS", iota: "as-999", want: "AS-999"},
			{name: "every prefix OC", iota: "OC-000", want: "OC-000"},
			{name: "every prefix SA", iota: "SA-042", want: "SA-042"},

			{name: "bad prefix", iota: "XX-ABC", msg: "IOTA reference XX-ABC is not correct. Must start with AF-, AN-, AS-, EU-, NA-, OC- or SA-"},
			{name: "bad prefix digits", iota: "XX-001", msg: "IOTA reference XX-001 is not correct. Must start with AF-, AN-, AS-, EU-, NA-, OC- or SA-"},
			{name: "two digits", iota: "NA-01", msg: "IOTA value NA-01 is not valid."},
			{name: "space for hyphen", iota: "NA 001", msg: "IOTA reference NA 001 is not correct. Must start with AF-, AN-, AS-, EU-, NA-, OC- or SA-"},
			{name: "letters", iota: "NA-ABC", msg: "IOTA reference NA-ABC is not correct. Must have a number after the '-'"},
			{name: "four digits", iota: "NA-0011", msg: "IOTA value NA-0011 is not valid."},
			{name: "not trimmed", iota: " NA-001", msg: "IOTA value  NA-001 is not valid."},
			{name: "spaces only", iota: "      ", msg: "IOTA reference " + "      " + " is not correct. Must start with AF-, AN-, AS-, EU-, NA-, OC- or SA-"},
			{name: "markup", iota: "<eor>", msg: "IOTA value <EOR> is not valid."},
			{name: "digit then letter", iota: "NA-00A", msg: "IOTA reference NA-00A is not correct. Must have a number after the '-'"},
			// ToLong accepts these three-character tails, the library does
			// not (a signed or padded number is not an IOTA group): "sign",
			// "plus" and "padding".
			{name: "sign", iota: "NA--01", msg: "IOTA reference NA--01 is not correct. Must have a number after the '-'"},
			{name: "plus", iota: "NA-+01", msg: "IOTA reference NA-+01 is not correct. Must have a number after the '-'"},
			{name: "padding", iota: "NA- 01", msg: "IOTA reference NA- 01 is not correct. Must have a number after the '-'"},
			// wcstol takes ASCII 0-9 only, so the editor rejects this row too,
			// with the same message.
			{name: "non-ASCII digits", iota: "NA-\u0661\u0662\u0663", msg: "IOTA reference NA-\u0661\u0662\u0663 is not correct. Must have a number after the '-'"},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				st := usStation()
				st.IOTA = tc.iota
				fs, _, err := cfg.stationFields(st)
				if tc.msg != "" {
					if err == nil {
						t.Fatalf("IOTA %q accepted", tc.iota)
					}
					wantStationError(t, err, "IOTA", tc.msg)
					return
				}
				if err != nil {
					t.Fatalf("IOTA %q: %v", tc.iota, err)
				}
				var got string
				for _, f := range fs {
					if f.name == "IOTA" {
						got = f.value
					}
				}
				if got != tc.want {
					t.Errorf("IOTA %q stored as %q, want %q", tc.iota, got, tc.want)
				}
			})
		}
	}
}

// TestUnselectedStationFields: the fields flagged flags="4" (US_STATE
// config.xml:7451, CA_PROVINCE 713, JA_PREFECTURE 3135, FI_KUNTA 809) are the
// ones the editor insists on at apps/tqslwiz.cpp:1199-1204. TrustedQSL's
// library accepts a station without them, so ValidateStation does too.
func TestUnselectedStationFields(t *testing.T) {
	for _, name := range testConfigs {
		cfg := loadTestConfig(t, name)
		for _, tc := range []struct {
			name string
			st   Station
			want []string
		}{
			{"US without state", Station{Call: "KF0TST", DXCC: 291, GridSquare: "EM10"}, []string{"US_STATE"}},
			{"US with state", Station{Call: "KF0TST", DXCC: 291, Fields: map[string]string{"US_STATE": "TX"}}, nil},
			{"US state and county", usStation(), nil},
			{"Alaska without state", Station{Call: "KL7TST", DXCC: 6}, []string{"US_STATE"}},
			{"Canada without province", Station{Call: "VE3TST", DXCC: 1}, []string{"CA_PROVINCE"}},
			{"Canada with province", Station{Call: "VE3TST", DXCC: 1, Fields: map[string]string{"CA_PROVINCE": "ON"}}, nil},
			{"Japan without prefecture", Station{Call: "JA1TST", DXCC: 339}, []string{"JA_PREFECTURE"}},
			{"Japan with prefecture", Station{Call: "JA1TST", DXCC: 339, Fields: map[string]string{"JA_PREFECTURE": "01"}}, nil},
			{"Finland without kunta", Station{Call: "OH2TST", DXCC: 224}, []string{"FI_KUNTA"}},
			{"Finland with kunta", Station{Call: "OH2TST", DXCC: 224, Fields: map[string]string{"FI_KUNTA": "100"}}, nil},
			{"Germany has none", Station{Call: "DL1TST", DXCC: 230}, nil},
		} {
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				if err := cfg.ValidateStation(tc.st); err != nil {
					t.Fatalf("ValidateStation: %v", err)
				}
				got, err := cfg.UnselectedStationFields(tc.st)
				if err != nil {
					t.Fatalf("UnselectedStationFields: %v", err)
				}
				if !reflect.DeepEqual(got, tc.want) {
					t.Errorf("UnselectedStationFields = %#v, want %#v", got, tc.want)
				}
			})
		}
	}
}

func TestUnselectedStationFieldsErrors(t *testing.T) {
	cfg := loadTestConfig(t, "config-11.35.xml")
	got, err := cfg.UnselectedStationFields(Station{Call: "KF0TST"})
	if got != nil || !errors.Is(err, ErrInvalidStation) {
		t.Errorf("no DXCC: %v, %v, want nil and ErrInvalidStation", got, err)
	}
	st := usStation()
	st.GridSquare = "hello<eor>"
	want := cfg.ValidateStation(st)
	if _, err := cfg.UnselectedStationFields(st); err == nil || err.Error() != want.Error() {
		t.Errorf("bad grid: %v, want the error ValidateStation returns: %v", err, want)
	}
	var nilCfg *Config
	if got, err := nilCfg.UnselectedStationFields(usStation()); got != nil || !errors.Is(err, ErrConfig) {
		t.Errorf("nil Config: %v, %v, want nil and ErrConfig", got, err)
	}
}

// TestValidateStationReportsBadPageField: a page naming an undefined field
// gives TrustedQSL's configuration error from make_page (location.cpp:2187-2193),
// and the error is the configuration's fault, not the station's.
// tqsl_initStationLocationCapture calls make_page for every page of the
// configuration before it sets any value (location.cpp:2229-2240), so the
// page does not have to be one the station reaches.
func TestValidateStationReportsBadPageField(t *testing.T) {
	const locfields = `<locfields>
<field Id="DXCC" flags="0" intype="2" label="DXCC" len="20" type="C" />
<field Id="IOTA" flags="0" intype="1" label="IOTA" len="6" type="C" />
</locfields>`
	page := func(extra string) string {
		return `<locpages><page Id="1" follows="0"><pageField>DXCC</pageField><pageField>IOTA</pageField>` + extra + `</page>` +
			`<page Id="2" follows="1"><pageField>DXCC</pageField></page></locpages>`
	}
	reached := func(fields string) string {
		return `<locpages><page Id="1" follows="0"><pageField>DXCC</pageField></page>` +
			`<page Id="2" follows="1">` + fields + `</page></locpages>`
	}
	unreached := `<locpages><page Id="1" follows="0"><pageField>DXCC</pageField></page>` +
		`<page Id="9" follows="5"><pageField>NOPE</pageField></page></locpages>`
	good := Station{Call: "W1AW", DXCC: 291}

	// init_loc_maps accepts a field whose Id is empty (location.cpp:1669-1670),
	// and make_page still fails an empty pageField (2187).
	withEmptyID := strings.Replace(locfields, `</locfields>`,
		`<field Id="" flags="0" intype="1" label="Empty" len="6" type="C" /></locfields>`, 1)
	withSpaceID := strings.Replace(locfields, `</locfields>`,
		`<field Id=" " flags="0" intype="1" label="Space" len="6" type="C" /></locfields>`, 1)

	tests := []struct {
		name   string
		fields string // locfields, locfields when empty
		pages  string
		st     Station
		want   bool // a configuration error
	}{
		{"empty pageField with a field whose Id is empty", withEmptyID, reached(`<pageField></pageField>`), good, true},
		// getText returns the text as written, so " " is looked up as it is.
		{"white-space pageField, no such field", locfields, reached(`<pageField> </pageField>`), good, true},
		{"white-space pageField, field with that Id", withSpaceID, reached(`<pageField> </pageField>`), good, false},
		{"undefined field on the next page", "", reached(`<pageField>NOPE</pageField>`), good, true},
		{"empty pageField on the next page", "", reached(`<pageField></pageField>`), good, true},
		{"undefined field after a defined one", "", reached(`<pageField>DXCC</pageField><pageField>NOPE</pageField>`), good, true},
		{"undefined field on page 1", "", page(`<pageField>NOPE</pageField>`), good, true},
		// make_page runs for every page before update_page looks at any
		// value, so the configuration fault wins over a bad IOTA.
		{"undefined field after a bad value on the page", "", page(`<pageField>NOPE</pageField>`),
			Station{Call: "W1AW", DXCC: 291, IOTA: "bad"}, true},
		{"page the station does not reach", "", unreached, good, true},
		{"all fields defined", "", page(``), good, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fields := cmp.Or(tt.fields, locfields)
			cfg, err := ParseConfig(bytes.NewReader(configWithLocation(t, fields, tt.pages)))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			_, unsel := cfg.UnselectedStationFields(tt.st)
			_, details := StationDetails(cfg, tt.st)
			_, sign := SignData(cfg, tt.st, workedQSO())
			for name, err := range map[string]error{
				"ValidateStation": cfg.ValidateStation(tt.st), "UnselectedStationFields": unsel,
				"StationDetails": details, "SignData": sign,
			} {
				if !tt.want {
					if errors.Is(err, ErrConfig) {
						t.Errorf("%s: err = %v, want no configuration error", name, err)
					}
					continue
				}
				if !errors.Is(err, ErrConfig) || errors.Is(err, ErrInvalidStation) ||
					!strings.Contains(err.Error(), "TQSL Configuration file invalid - page references undefined field.") {
					t.Errorf("%s: err = %v, want ErrConfig with TrustedQSL's text and not ErrInvalidStation", name, err)
				}
			}
		})
	}
}

// TestInZoneMap: inMap (location.cpp:1683-1717) with both zones checked. An
// empty map matches everything. Each non-empty part is a pair, and a pair
// matches when each zone equals the pair's value or is 0 (1702). The
// pairs come from the glibc output in testdata/zonemap, which
// TestZonemapMatchesGlibc checks scanZonemap against. A pair value that no
// part has set equals no zone, which is this package's choice for what
// TrustedQSL reads uninitialized (see scanZonemap), though a zone of 0 still
// matches it.
func TestInZoneMap(t *testing.T) {
	tests := []struct {
		zonemap string
		cq, itu int
		want    bool
	}{
		{"", 5, 8, true},
		{"", 0, 0, true},
		{"08:05", 5, 8, true},
		{"08:05", 4, 8, false},
		{"08:05", 5, 7, false},
		{"08:05", 0, 8, true},
		{"08:05", 5, 0, true},
		{"08:05", 0, 0, true},
		{"08:05,07:04", 4, 7, true},
		{"08:05,07:04", 5, 7, false}, // a pair is never mixed with another
		{"08:05, 07:04", 4, 7, true},
		{"08:05,", 5, 8, true},
		{",07:04", 4, 7, true},
		{"08:05,,07:04", 4, 7, true},
		{"07:04abc", 4, 7, true},
		{",", 0, 0, false}, // no part: the loop never runs
		{",,", 5, 8, false},
		{"x", 5, 8, false},
		{"x", 0, 0, true}, // an unset value still equals the zone 0
		{"x", 0, 8, false},
		{"8:", 0, 8, true},
		{"8:", 5, 8, false},
		{"08:05,x", 5, 8, true}, // x assigns nothing, the pair stays 8:5
		{"08:05,9", 5, 9, true}, // 9 sets the ITU value, CQ stays 5
		{"08:05,9", 5, 8, true},
		{"08:05,9", 4, 9, false},
		{"1:2,:4,5:", 2, 5, true},
		{"-8:-5", -5, -8, true},
		{"4294967297:1", 1, 1, true}, // truncated to 32 bits, as glibc does
	}
	for _, tt := range tests {
		t.Run(tt.zonemap, func(t *testing.T) {
			if got := inZoneMap(tt.cq, tt.itu, tt.zonemap); got != tt.want {
				t.Errorf("inZoneMap(cq %d, itu %d, %q) = %v, want %v", tt.cq, tt.itu, tt.zonemap, got, tt.want)
			}
		})
	}
}

// TestValidateStationRangeOrder: update_page fails a list field whose upper is
// below its lower with "field range order incorrect." (location.cpp:2065-2070),
// whatever the station sets. It gets there for a field that is not CALL or
// DXCC (1807), has no dependsOn (1965-1966, else at 2014), has no <enums>
// (2022, 2045) and has intype LIST or DDLIST (2047-2048). update_page runs for
// the page the station is on (callers 2237, 2269, 2331, 2376, 2975, each with
// loc->page or page 1), so a page the station does not reach is not checked.
func TestValidateStationRangeOrder(t *testing.T) {
	const base = `<field Id="CALL" flags="0" intype="2" label="Call Sign" len="20" type="C" />
<field Id="DXCC" flags="0" intype="2" label="DXCC" len="20" type="C" />`
	rng := func(attrs, inner string) string {
		return `<locfields>` + base + `<field Id="RNG" label="Rng" len="2" type="I" ` + attrs + `>` + inner + `</field></locfields>`
	}
	const bad = `intype="2" lower="10" upper="5"`
	const onPage1 = `<locpages><page Id="1" follows="0"><pageField>CALL</pageField><pageField>DXCC</pageField><pageField>RNG</pageField></page></locpages>`
	const onPage2 = `<locpages><page Id="1" follows="0"><pageField>CALL</pageField><pageField>DXCC</pageField></page>` +
		`<page Id="2" follows="1"><pageField>RNG</pageField></page></locpages>`
	const unreached = `<locpages><page Id="1" follows="0"><pageField>CALL</pageField><pageField>DXCC</pageField></page>` +
		`<page Id="9" follows="5"><pageField>RNG</pageField></page></locpages>`
	empty := Station{Call: "W1AW", DXCC: 291}
	set := Station{Call: "W1AW", DXCC: 291, Fields: map[string]string{"RNG": "7"}}

	tests := []struct {
		name   string
		fields string
		pages  string
		st     Station
		want   bool // a configuration error
	}{
		{"reached, empty value", rng(bad, ""), onPage1, empty, true},
		{"reached, set value", rng(bad, ""), onPage1, set, true},
		{"next page, empty value", rng(bad, ""), onPage2, empty, true},
		{"page not reached", rng(bad, ""), unreached, empty, false},
		{"with enums", rng(bad, `<enums><enum value="7">7</enum></enums>`), onPage1, set, false},
		{"upper equals lower", rng(`intype="2" lower="5" upper="5"`, ""), onPage1, empty, false},
		{"text field", rng(`intype="1" lower="10" upper="5"`, ""), onPage1, empty, false},
		{"list field with dependsOn", rng(`intype="3" lower="10" upper="5" dependsOn="DXCC"`, ""), onPage1, empty, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := ParseConfig(bytes.NewReader(configWithLocation(t, tt.fields, tt.pages)))
			if err != nil {
				t.Fatalf("ParseConfig: %v", err)
			}
			err = cfg.ValidateStation(tt.st)
			if !tt.want {
				if err != nil {
					t.Errorf("ValidateStation: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrConfig) || errors.Is(err, ErrInvalidStation) ||
				!strings.Contains(err.Error(), "TQSL Configuration file invalid - field range order incorrect.") {
				t.Errorf("ValidateStation = %v, want ErrConfig with TrustedQSL's text and not ErrInvalidStation", err)
			}
		})
	}
}
