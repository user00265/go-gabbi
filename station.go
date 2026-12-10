package gabbi

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Station is a station location: the values TrustedQSL stores for one entry
// in its Station Locations list. Zero or empty fields are unset.
//
// The fields of page 1 of the configuration's location pages have their own
// struct fields. Everything else, such as the US state and county, goes in
// Fields, keyed by the GAbbI field id. Which ids are allowed depends on the
// configuration and on DXCC: for DXCC 291 (USA) the current configuration has
// US_STATE, US_COUNTY and US_PARK.
//
// TrustedQSL can also take station values from MY_* fields in an ADIF log.
// This package does not: the caller builds the Station.
type Station struct {
	// Call is the station callsign. It must match the certificate.
	Call string
	// DXCC is the ARRL DXCC entity number, such as 291 for the USA.
	DXCC int
	// GridSquare is the Maidenhead locator, or a comma-separated list of
	// them. It is checked and uppercased the way TrustedQSL's station editor
	// does: see [Config.ValidateStation]. Leave it empty for none; white
	// space alone is an error.
	GridSquare string
	// ITUZ and CQZ are the ITU and CQ zones. 0 means unset.
	ITUZ, CQZ int
	// IOTA is the Islands On The Air reference, such as "NA-001". It is
	// uppercased and must be exactly six characters, with no surrounding
	// white space. Leave it empty for none; white space alone is an error.
	IOTA string
	// Fields holds the other location fields by GAbbI id, such as
	// "US_STATE": "TX". Values of list fields are the configuration's
	// enum values, not their labels: "TX", not "Texas". They match
	// ignoring case. The ids of the typed fields above (CALL, DXCC,
	// GRIDSQUARE, ITUZ, CQZ and IOTA) are not allowed here.
	Fields map[string]string
}

// stationField is one GAbbI field of a tSTATION record.
type stationField struct {
	name, value string
}

// typedStationFields returns the GAbbI ids that have their own Station
// field. It returns an array, a fresh value on each call, so there is no
// package state to modify.
func typedStationFields() [6]string {
	return [...]string{"CALL", "DXCC", "GRIDSQUARE", "ITUZ", "CQZ", "IOTA"}
}

// primarySubdivision is one entry of primarySubdivisions.
type primarySubdivision struct{ id, errText string }

// primarySubdivisions returns TrustedQSL's sasMapping
// (location.cpp:1768-1777): the fields that can be a location's primary
// subdivision, in priority order, with the error text for a zone mismatch.
// Like typedStationFields it returns an array value.
func primarySubdivisions() [7]primarySubdivision {
	return [...]primarySubdivision{
		{"US_STATE", "Invalid zone selections for state"},
		{"CA_PROVINCE", "Invalid zone selections for province"},
		{"RU_OBLAST", "Invalid zone selections for oblast"},
		{"CN_PROVINCE", "Invalid zone selections for province"},
		{"AU_STATE", "Invalid zone selections for state"},
		{"JA_PREFECTURE", "Invalid zone selections for prefecture"},
		{"FI_KUNTA", "Invalid zone selections for kunta"},
	}
}

// Location field input types (tqsllib.h:978-981) and the UPPER flag
// (location.h:15).
const (
	intypeDDList  = 2
	intypeList    = 3
	intypeBadZone = 4

	flagUpper = 1
	// flagSelNxt marks a field the station editor asks the user to select
	// (TQSL_LOCATION_FIELD_SELNXT, location.h:17).
	flagSelNxt = 4
)

// stationError is an invalid station field. It wraps [ErrInvalidStation]
// and carries the GAbbI field name, so the Writer can report it in
// [QSOError.Field].
type stationError struct {
	field, msg string
}

func (e *stationError) Error() string {
	return ErrInvalidStation.Error() + ": " + e.field + ": " + e.msg
}

func (e *stationError) Unwrap() error { return ErrInvalidStation }

func stationErr(field, format string, args ...any) error {
	return &stationError{field: field, msg: fmt.Sprintf(format, args...)}
}

// ValidateStation checks st against the configuration and returns an error
// wrapping [ErrInvalidStation] that names the offending field.
//
// A page of the configuration may name a field the configuration does not
// define. [ParseConfig] accepts that. TrustedQSL finds out when it creates a
// station location, which builds every page (location.cpp:2229-2234,
// 2187-2193), and so does ValidateStation: for any station the error wraps
// [ErrConfig] and not [ErrInvalidStation], because the fault is in the
// configuration, and it carries TrustedQSL's text. The same holds for every
// function that validates a station.
//
// A list field with no <enums>, no dependsOn and an upper limit below its
// lower one fails the same way, for any value or none, when the station is on
// its page (update_page, location.cpp:2065-2070).
//
// Checked here, and not by TrustedQSL's library (tqsllib):
//
//   - Call is run through the QSO callsign check. TrustedQSL does not check
//     station callsigns, because it takes them from certificates.
//   - A list value that matches no configured value is rejected. When
//     TrustedQSL loads a saved station it leaves such a value unselected and
//     says nothing (location.cpp:2943-2957). A CQ or ITU zone outside the list
//     is rejected too; loading drops it and reports it, and the application
//     adds "The invalid data was ignored." (location.cpp:2958-2961,
//     2985-2992; apps/tqsl.cpp:1852).
//   - A list value is matched ignoring case against the configured value
//     only. tqsl_setLocationField also takes a fuzzy match on the label
//     (location.cpp:4154-4161), such as "Texas" for "TX", and this package
//     does not.
//   - A Fields key for a field that is not on the pages the station reaches
//     is rejected, even when its value is empty. The reached pages are page
//     1, then the page that follows it and whose dependency matches, and so
//     on. The typed ids (CALL, DXCC, GRIDSQUARE, ITUZ, CQZ, IOTA) are
//     rejected in Fields; use the Station fields.
//   - NUL bytes in station text are rejected to avoid C string truncation.
//   - A GridSquare list longer than the 27 characters the field holds is
//     rejected. tqsl_setLocationFieldCharData cuts it silently
//     (location.cpp:2718).
//   - List and numeric values are matched without trimming surrounding
//     whitespace. Text fields are trimmed when the station is written.
//
// Checked here because TrustedQSL's station editor checks it and tqsllib does
// not:
//
//   - GridSquare is split on commas, each token trimmed and passed through
//     the rules of tqsl_verifyGridFormat (location.cpp:628-691), as
//     apps/tqslwiz.cpp:1038-1141 does. A single grid has 2, 4, 6, 8, 10 or 12
//     characters, a list member 2, 4 or 6. The stored value is uppercase.
//     The editor cuts a longer token to that length and stores the cut text;
//     this package rejects it, which is stricter than the editor.
//   - IOTA must be six characters, with no surrounding white space, begin
//     with AF-, AN-, AS-, EU-, NA-, OC- or SA-, and end in three ASCII digits
//     (apps/tqslwiz.cpp:1150-1169). The editor's own number test also takes a
//     sign or a leading space there. This package does not.
//
// Left to the calling application, because TrustedQSL's library accepts the
// station and only its editor checks these:
//
//   - A required subdivision (US state, Canadian province, Japanese
//     prefecture, Finnish kunta). The editor shows "You must select a ..."
//     and stops the first Next (apps/tqslwiz.cpp:1199-1206); its page-change
//     handler lets the next Next through while the grid text is unchanged
//     (apps/tqslwiz.cpp:1264-1282). Use [Config.UnselectedStationFields] to
//     find out which are missing.
//   - Whether a well-formed grid fits the station. The editor only warns
//     about a grid that does not match the DXCC entity or primary
//     subdivision, and lets the user continue (apps/tqslwiz.cpp:1097-1135).
//
// The same in TrustedQSL:
//
//   - Call and DXCC are required, and DXCC must be a configured entity.
//     Deleted entities are accepted; whether the certificate allows one is
//     checked when signing.
//   - A list value set through tqsl_setLocationField must match a configured
//     value for its dependency, such as a county of the selected state; that
//     function returns an error for one that does not (location.cpp:4185).
//   - ITUZ and CQZ, when set, must be within the configured range and fit
//     the zone map of the DXCC entity and of the primary subdivision (state,
//     province, oblast, prefecture or kunta). 0 matches any zone.
//
// ValidateStation does not change st. The canonical forms (the configured
// spelling of list values, uppercased callsign, grid and IOTA) are applied
// when the station is written. A nil Config gives an error wrapping
// [ErrConfig].
func (c *Config) ValidateStation(st Station) error {
	if c == nil {
		return fmt.Errorf("%w: nil Config", ErrConfig)
	}
	_, _, err := c.stationFields(st)
	return err
}

// UnselectedStationFields returns the GAbbI ids of the fields that TrustedQSL's
// station editor asks the user to select, and that st leaves empty. They are
// the fields flagged "must be selected" in the configuration (flags="4",
// TQSL_LOCATION_FIELD_SELNXT, location.h:17) on the pages st reaches: for a US
// station without a state it returns US_STATE. The editor stops the first Next
// on such a station and lets the next one through while the grid text is
// unchanged (apps/tqslwiz.cpp:1199-1206, 1264-1282); TrustedQSL's library and
// [Config.ValidateStation] accept it, so an application calls this to ask the
// user before it signs. The ids are in page order, and the result is nil when
// there are none.
//
// For an invalid station it returns the error [Config.ValidateStation] returns,
// which wraps [ErrConfig] for a faulty configuration page, and for a nil Config
// an error wrapping [ErrConfig].
func (c *Config) UnselectedStationFields(st Station) ([]string, error) {
	if c == nil {
		return nil, fmt.Errorf("%w: nil Config", ErrConfig)
	}
	_, unselected, err := c.stationFields(st)
	return unselected, err
}

// rawStationValue returns the value st gives for the field id, before
// canonicalization.
func rawStationValue(st Station, id string) string {
	switch id {
	case "CALL":
		return st.Call
	case "DXCC":
		return itoaNonZero(st.DXCC)
	case "GRIDSQUARE":
		return st.GridSquare
	case "ITUZ":
		return itoaNonZero(st.ITUZ)
	case "CQZ":
		return itoaNonZero(st.CQZ)
	case "IOTA":
		return st.IOTA
	}
	return st.Fields[id]
}

func itoaNonZero(n int) string {
	if n == 0 {
		return ""
	}
	return strconv.Itoa(n)
}

// checkPages fails when a location page names an undefined field. TrustedQSL
// builds every page when it creates or loads a station location, before it
// sets any value (tqsl_initStationLocationCapture, location.cpp:2229-2234,
// called by tqsl_getStationLocation, 3233-3237; make_page, 2187-2193), so one
// bad page fails every station, reached or not. An empty pageField fails
// whatever fields exist (2187). The error wraps [ErrConfig]. stationFields
// calls it first, and so does Writer.prepareQSO, ahead of the QSO checks; Sign
// reaches it through stationFields.
func (c *Config) checkPages() error {
	for _, p := range c.pages() {
		for _, fid := range p.fields {
			if _, ok := c.locField(fid); fid == "" || !ok {
				return invalid("page references undefined field. (page %d, field %q)", p.id, fid)
			}
		}
	}
	return nil
}

// stationFields validates st and returns its tSTATION fields in
// configuration page order, with canonical values, leaving out empty values
// and BADZONE fields. It is the single source for the tSTATION record and
// the station part of the sign data. It also returns the ids of the fields on
// the reached pages that the editor asks for and st leaves empty, in page
// order. When st is invalid it returns the error ValidateStation returns.
func (c *Config) stationFields(st Station) ([]stationField, []string, error) {
	if err := c.checkPages(); err != nil {
		return nil, nil, err
	}
	for _, value := range []struct{ field, text string }{
		{"CALL", st.Call}, {"GRIDSQUARE", st.GridSquare}, {"IOTA", st.IOTA},
	} {
		if strings.ContainsRune(value.text, 0) {
			return nil, nil, stationErr(value.field, "field contains NUL byte")
		}
	}
	keys := make([]string, 0, len(st.Fields))
	for field := range st.Fields {
		keys = append(keys, field)
	}
	slices.Sort(keys)
	for _, field := range keys {
		value := st.Fields[field]
		if strings.ContainsRune(field, 0) || strings.ContainsRune(value, 0) {
			return nil, nil, stationErr(field, "field contains NUL byte")
		}
	}
	if st.Call == "" {
		return nil, nil, stationErr("CALL", "callsign is required")
	}
	if call := asciiUpper(st.Call); !checkCallSign(call) {
		return nil, nil, stationErr("CALL", "Invalid amateur CALL (%s)", call)
	}
	if st.DXCC == 0 {
		return nil, nil, stationErr("DXCC", "DXCC entity is required")
	}
	ent, ok := c.dxcc(st.DXCC)
	if !ok {
		return nil, nil, stationErr("DXCC", "unknown DXCC entity %d", st.DXCC)
	}

	var (
		out        []stationField
		unselected []string
		values     = map[string]string{} // canonical values by id
		selected   = map[string]enumItem{}
		onPages    = map[string]bool{}
	)
	pages := c.pages()
	visited := map[int]bool{}
	for id := 1; id > 0 && !visited[id]; id = nextPage(pages, id, values) {
		visited[id] = true
		i, found := slices.BinarySearchFunc(pages, id, func(p locPage, id int) int { return p.id - id })
		if !found {
			break
		}
		// update_page runs for the page a station is on, and fails the page
		// before any value on it is looked at.
		for _, fid := range pages[i].fields {
			if f, _ := c.locField(fid); badRange(f) {
				return nil, nil, invalid("field range order incorrect. (page %d, field %q)", id, fid)
			}
		}
		for _, fid := range pages[i].fields {
			if onPages[fid] {
				continue
			}
			onPages[fid] = true
			f, _ := c.locField(fid)
			if f.intype == intypeBadZone {
				continue
			}
			raw := rawStationValue(st, fid)
			if raw == "" {
				if f.flags == flagSelNxt {
					unselected = append(unselected, fid)
				}
				continue
			}
			v, item, err := c.resolveStationField(f, raw, values)
			if err != nil {
				return nil, nil, err
			}
			if v == "" {
				continue
			}
			values[fid] = v
			if item != nil {
				selected[fid] = *item
			}
			out = append(out, stationField{name: fid, value: v})
		}
	}

	for _, id := range typedStationFields() {
		if _, ok := st.Fields[id]; ok {
			return nil, nil, stationErr(id, "use the Station field, not Fields")
		}
		if rawStationValue(st, id) != "" && !onPages[id] {
			return nil, nil, stationErr(id, "not a location field for DXCC %d", st.DXCC)
		}
	}
	for _, k := range keys {
		f, ok := c.locField(k)
		if !ok || !onPages[k] || f.intype == intypeBadZone {
			return nil, nil, stationErr(k, "not a location field for DXCC %d", st.DXCC)
		}
	}

	if err := checkZones(st, ent, onPages, selected); err != nil {
		return nil, nil, err
	}
	return out, unselected, nil
}

// badRange reports whether update_page fails f with "field range order
// incorrect." (location.cpp:2065-2070). That needs a field that is not CALL or
// DXCC (1807), has no dependsOn (1965-1966, else at 2014), has no <enums>
// (2022, 2045), has intype LIST or DDLIST (2047-2048), and has upper below
// lower.
func badRange(f locField) bool {
	return f.id != "CALL" && f.id != "DXCC" && f.dependsOn == "" && f.enums == nil &&
		(f.intype == intypeList || f.intype == intypeDDList) && f.upper < f.lower
}

// nextPage is find_next_page (location.cpp:2340-2362): the first page, by
// Id, that follows page cur and either has no dependsOn or whose dependsOn
// field has the selected value equal to its dependency. It returns 0 when
// there is none.
func nextPage(pages []locPage, cur int, values map[string]string) int {
	for _, p := range pages {
		if p.follows != cur {
			continue
		}
		if p.dependsOn == "" || values[p.dependsOn] == p.dependency {
			return p.id
		}
	}
	return 0
}

// resolveStationField validates the non-empty raw value of field f and
// returns its canonical value, and the selected enum item for list fields
// with enumerations. values holds the canonical values resolved so far.
func (c *Config) resolveStationField(f locField, raw string, values map[string]string) (string, *enumItem, error) {
	switch {
	case f.id == "CALL":
		// The callsign list holds certificate callsigns
		// (location.cpp:1820-1858), matched ignoring case
		// (location.cpp:4146-4148). Checked in stationFields.
		return asciiUpper(raw), nil, nil
	case f.id == "DXCC":
		// The entity list (location.cpp:1860-1945). Checked in
		// stationFields.
		return raw, nil, nil
	case f.id == "GRIDSQUARE":
		v, err := gridSquareValue(raw, f.length)
		return v, nil, err
	case f.id == "IOTA":
		if msg := iotaProblem(raw); msg != "" {
			return "", nil, stationErr(f.id, "%s", msg)
		}
		return asciiUpper(raw), nil, nil
	case f.intype == intypeDDList || f.intype == intypeList:
		if f.enums != nil {
			dep := ""
			if f.dependsOn != "" {
				dep = values[f.dependsOn]
			}
			// tqsl_setLocationField (location.cpp:4140-4148) matches
			// item text ignoring case and keeps the item's text.
			want := asciiUpper(raw)
			for i, e := range f.enums[dep] {
				if asciiUpper(e.value) == want {
					return e.value, &f.enums[dep][i], nil
				}
			}
			if f.dependsOn != "" {
				return "", nil, stationErr(f.id, "%q is not a valid value for %s %q", raw, f.dependsOn, dep)
			}
			return "", nil, stationErr(f.id, "%q is not a valid value", raw)
		}
		if f.typ == "I" {
			// A numeric range list such as CQZ or ITUZ
			// (location.cpp:2046-2116).
			n, err := strconv.Atoi(raw)
			if err != nil || n < f.lower || n > f.upper {
				return "", nil, stationErr(f.id, "%q is not between %d and %d", raw, f.lower, f.upper)
			}
			return strconv.Itoa(n), nil, nil
		}
		return "", nil, stationErr(f.id, "the configuration lists no values")
	}
	// Text fields are trimmed, and uppercased when flagged
	// (location.cpp:3485-3489).
	v := strings.Trim(raw, cSpaces)
	if f.flags&flagUpper != 0 {
		v = asciiUpper(v)
	}
	return v, nil, nil
}

// gridSquareValue is the station editor's handling of the GRIDSQUARE text
// (apps/tqslwiz.cpp:1038-1141). wxStringTokenizer splits it on commas, keeping
// empty tokens except the ones after the last non-empty token, but returning
// one empty token for a string of commas alone. Each token is trimmed and
// checked by verifyGrid, with twelve set only when there is a single token.
// The editor stores the tokens as verifyGrid returns them, joined by commas.
// maxLen is the field's len; TrustedQSL cuts a longer value silently
// (location.cpp:2718), this function rejects it. The tokenizer behavior is
// from wxWidgets 3.2, src/common/tokenzr.cpp (SetString, DoHasMoreTokens);
// TrustedQSL's tree does not contain wxWidgets.
func gridSquareValue(raw string, maxLen int) (string, error) {
	tokens := strings.Split(raw, ",")
	for len(tokens) > 1 && tokens[len(tokens)-1] == "" {
		tokens = tokens[:len(tokens)-1]
	}
	stored := make([]string, len(tokens))
	for i, tok := range tokens {
		tok = strings.Trim(tok, cSpaces)
		g, msg := verifyGrid(tok, len(tokens) == 1)
		if msg != "" {
			return "", stationErr("GRIDSQUARE", "%s: %s", tok, msg)
		}
		stored[i] = g
	}
	v := strings.Join(stored, ",")
	if len(v) > maxLen {
		return "", stationErr("GRIDSQUARE", "grid list is %d characters, longer than the %d the field holds", len(v), maxLen)
	}
	return v, nil
}

// verifyGrid follows tqsl_verifyGridFormat (location.cpp:628-691). It
// uppercases and trims grid, then checks the length (2, 4 or 6, and 8, 10 or
// 12 when twelve is set) and the pairs: letters A-R, digits, letters A-X,
// digits, letters A-X, digits. It returns the uppercase text, or the editor's
// message (apps/tqslwiz.cpp:1065-1084) for the first fault. TrustedQSL cuts
// the token to 12 or 6 bytes before it checks it (location.cpp:635-638); this
// function rejects a longer token with the format message. The checks are on
// bytes, so a non-ASCII byte is never a letter or digit.
func verifyGrid(grid string, twelve bool) (g, msg string) {
	g = strings.Trim(asciiUpper(grid), cSpaces)
	limit := 6
	if twelve {
		limit = 12
	}
	if n := len(g); n == 0 || n%2 != 0 || n > limit {
		return "", "Invalid Gridsquare Format"
	}
	inRange := func(i int, lo, hi byte) bool { return g[i] >= lo && g[i] <= hi }
	// Each entry checks the byte pair at 2i, 2i+1 and names the fault.
	for i, p := range [...]struct {
		lo, hi      byte
		first, next string
	}{
		{'A', 'R', "Invalid Grid Field", "Invalid Grid Field"},
		{'0', '9', "Invalid Grid Square", "Invalid Grid Subsquare"},
		{'A', 'X', "Invalid Grid Subsquare", "Invalid Grid Subsquare"},
		{'0', '9', "Invalid Grid Sub-subsquare", "Invalid Grid Sub-subsquare"},
		{'A', 'X', "Invalid Grid Sub-subsquare", "Invalid Grid Sub-subsquare"},
		{'0', '9', "Invalid Grid Sub-subsquare", "Invalid Grid Sub-subsquare"},
	} {
		if 2*i >= len(g) {
			break
		}
		if !inRange(2*i, p.lo, p.hi) {
			return "", p.first
		}
		if !inRange(2*i+1, p.lo, p.hi) {
			return "", p.next
		}
	}
	return g, ""
}

// iotaProblem is the station editor's IOTA check (apps/tqslwiz.cpp:1150-1169).
// It returns the editor's message, or "" when raw is acceptable. The editor
// does not trim. Its last test is wxString::ToLong on the final three
// characters, which also takes leading white space and one sign (wxWidgets
// 3.2, src/common/string.cpp, ToLong and WX_STRING_TO_X_TYPE_END; TrustedQSL's
// tree does not contain wxWidgets). This function takes ASCII digits only.
func iotaProblem(raw string) string {
	v := asciiUpper(raw)
	r := []rune(v)
	if len(r) != 6 {
		return fmt.Sprintf("IOTA value %s is not valid.", v)
	}
	if !slices.Contains([]string{"AF-", "AN-", "AS-", "EU-", "NA-", "OC-", "SA-"}, string(r[:3])) {
		return fmt.Sprintf("IOTA reference %s is not correct. Must start with AF-, AN-, AS-, EU-, NA-, OC- or SA-", v)
	}
	for _, d := range r[3:] {
		if d < '0' || d > '9' {
			return fmt.Sprintf("IOTA reference %s is not correct. Must have a number after the '-'", v)
		}
	}
	return ""
}

// checkZones is the zone sanity check at the end of update_page
// (location.cpp:2124-2160). The entity's zonemap is checked first, then the
// primary subdivision's. The error text is the subdivision's whenever the
// location has one, even when only the entity check failed, because
// get_primary_sub overwrites it (location.cpp:2144).
func checkZones(st Station, ent entity, onPages map[string]bool, selected map[string]enumItem) error {
	ok := inZoneMap(st.CQZ, st.ITUZ, ent.zonemap)
	text := "Invalid zone selections for DXCC entity"
	for _, ps := range primarySubdivisions() {
		if !onPages[ps.id] {
			continue
		}
		text = ps.errText
		// An unset subdivision selects [None], whose zonemap is empty.
		if item, set := selected[ps.id]; set && !inZoneMap(st.CQZ, st.ITUZ, item.zonemap) {
			ok = false
		}
		break
	}
	if !ok {
		return stationErr("CQZ/ITUZ", "%s", text)
	}
	return nil
}

// inZoneMap is inMap (location.cpp:1683-1717) with both zones checked: an
// empty map matches everything, a zone of 0 matches any value, and a map with
// no non-empty part matches nothing. It reads the map with scanZonemap at each
// call, so a Config holds no parsed form.
func inZoneMap(cq, itu int, zm string) bool {
	if zm == "" {
		return true
	}
	for _, p := range scanZonemap(zm) {
		if ((p.cqSet && p.cq == cq) || cq == 0) && ((p.ituSet && p.itu == itu) || itu == 0) {
			return true
		}
	}
	return false
}
