package gabbi

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// tq8KnownGaps lists golden cases that should pass and do not yet, each with
// the reason it fails. An entry is deleted when the library is corrected.
var tq8KnownGaps = map[string]string{}

// tq8StoreDifferences lists the cases whose duplicate store go-gabbi keeps
// differently from TrustedQSL on purpose (see DupeStore). Each value is the
// reason. The golden test compares only their first run's records and outcomes.
// TestSignDupeStoreAgainstTrustedQSL asserts their stores and later runs.
var tq8StoreDifferences = map[string]string{
	"dupe-gained": "the station gained a field: go-gabbi signs the QSO and replaces its row, so the next run reports a duplicate; " +
		"TrustedQSL signs it again on every run and keeps the old row",
	"dupe-lost": "the station lost a field: go-gabbi signs the QSO and replaces its row, so the next run reports a duplicate; " +
		"TrustedQSL signs it again on every run and keeps the old row",
	"dupe-legacy": "a legacy key matches: go-gabbi deletes the legacy row and stores the current key; " +
		"TrustedQSL keeps the legacy row and adds the current key",
	"dupe-legacy-current": "legacy and current keys are both stored: go-gabbi deletes the legacy row and replaces the current row; " +
		"TrustedQSL keeps the legacy row and leaves the current row's old details",
}

// tq8Exception names one QSO of a case by its 0-based input index.
type tq8Exception struct {
	Case  string
	Index int
}

// tq8Rejection is why go-gabbi rejects a QSO that TrustedQSL signs: the
// GAbbI field its *QSOError must name, and the reason.
type tq8Rejection struct {
	Field, Reason string
}

// tq8Exceptions lists the QSOs that TrustedQSL signs and go-gabbi rejects.
// The tests expect Failed with a *QSOError on the listed field for each, and
// leave its tCONTACT out of the expected records. TestSignPolicyMatchesTrustedQSL
// fails if an entry is never applied. No other QSO may be listed here.
var tq8Exceptions = map[tq8Exception]tq8Rejection{
	{"junk", 6}: {"FREQ", "permanent: FREQ \"+14.074\" is not an ADIF Number, and TrustedQSL would sign the raw text (tqslconvert.cpp:991-999)"},
	{"junk", 10}: {"MODE", "permanent: the record has <MODE:0>. TrustedQSL's trailing white-space strip has no lower bound, so for an empty " +
		"value it reads the byte before the buffer (tqslconvert.cpp:966-968); the field is still set, and the mode comes " +
		"from SUBMODE (984-987, 1409-1429). A QSO cannot tell a blank MODE from an absent one, and TrustedQSL rejects " +
		"an absent MODE."},
}

// tq8Message names one QSO by case, 1-based run and 0-based input index.
type tq8Message struct {
	Case       string
	Run, Index int
}

// tq8MessageDiff is a QSO that both libraries reject with different text:
// TrustedQSL's custom error text, the *QSOError Detail go-gabbi gives, and
// the reason.
type tq8MessageDiff struct {
	TQSL, Gabbi, Reason string
}

// tq8MessageDifferences lists the QSOs that TrustedQSL rejects with its
// custom error (code 4) and whose go-gabbi Detail is not the same text. For
// every other such QSO the Detail must equal TrustedQSL's text. The tests
// fail on an entry whose texts are equal, never applied, or stale.
var tq8MessageDifferences = map[tq8Message]tq8MessageDiff{
	{"freq-nonband", 1, 4}: {
		TQSL:  "Invalid BAND ()",
		Gabbi: "Invalid contact - QSO does not specify a band or frequency",
		Reason: "TrustedQSL strips white space from each field value (tqslconvert.cpp:960-969), so a " +
			"one-space BAND or FREQ becomes an empty string that is not NULL. The trailing strip has " +
			"no lower bound, so it also reads the byte before the buffer (966-968). Any non-NULL value " +
			"sets band_set (982-983, 991-992), and an empty frequency infers an empty band " +
			"(1233-1234; tqsl_infer_band returns \"\" when no band matches, 636), so the band " +
			"lookup fails (1438-1444). A QSO has no flag for a present field, and precheckQSO " +
			"treats a value that trims to empty as absent (qso.go:221), so go-gabbi reports " +
			"the missing band or frequency, as TrustedQSL does for a record with neither " +
			"field (1349-1353). Both reject the QSO.",
	},
}

// fixtureErrorCodes returns the codes of the QSO errors in events, leaving
// out code 23 (TQSL_SIGNINIT_ERROR), which the harness raises once per
// certificate, and code 37 (duplicate).
func fixtureErrorCodes(events []fixtureEvent) []int {
	var codes []int
	for _, e := range events {
		if e.Rec == "" && e.Code != 23 && e.Code != 37 && !slices.Contains(codes, e.Code) {
			codes = append(codes, e.Code)
		}
	}
	return codes
}

// tq8OwnTestCases lists the cases whose events hold a policy error and that
// a test other than TestSignPolicyMatchesTrustedQSL runs, with that test.
var tq8OwnTestCases = map[string]string{
	"deferred-station": "TestSignDeferredStationMatchesTrustedQSL",
}

// caseErrorCodes returns the QSO error codes (see fixtureErrorCodes) of every
// run of case c.
func caseErrorCodes(t *testing.T, version string, c tq8Case) []int {
	t.Helper()
	var codes []int
	for run := 1; run <= len(c.Runs); run++ {
		for _, code := range fixtureErrorCodes(readEvents(t, version, c.Name, run)) {
			if !slices.Contains(codes, code) {
				codes = append(codes, code)
			}
		}
	}
	return codes
}

// TestSignTrustedQSLGolden signs each case's QSOs and compares the records
// with what TrustedQSL wrote, for every fixture version. A case whose events
// hold an error other than a duplicate is a policy question and belongs to
// TestSignPolicyMatchesTrustedQSL or to a test named in tq8OwnTestCases. The
// parent test checks that every such case is in one of those two lists.
func TestSignTrustedQSLGolden(t *testing.T) {
	cases := caseNames(t, "tq8")
	for name, test := range tq8OwnTestCases {
		if !slices.Contains(cases, name) {
			t.Errorf("tq8OwnTestCases[%q] (%s) is not a case in testdata/tq8/cases", name, test)
		}
	}
	for _, version := range fixtureVersions() {
		for _, name := range cases {
			codes := caseErrorCodes(t, version, loadTQ8Case(t, name))
			_, own := tq8OwnTestCases[name]
			if len(codes) > 0 && !own && !slices.Contains(tq8PolicyCases, name) {
				t.Errorf("%s case %s: TrustedQSL reports error codes %v, and no test runs it: add it to tq8PolicyCases, or to tq8OwnTestCases with its test", version, name, codes)
			}
		}
	}
	for _, m := range []struct {
		name string
		keys []string
	}{
		{"tq8KnownGaps", slices.Collect(maps.Keys(tq8KnownGaps))},
		{"tq8StoreDifferences", slices.Collect(maps.Keys(tq8StoreDifferences))},
	} {
		for _, k := range m.keys {
			if !slices.Contains(cases, k) {
				t.Errorf("%s[%q] is not a case in testdata/tq8/cases", m.name, k)
			}
		}
	}
	for _, version := range fixtureVersions() {
		t.Run(version, func(t *testing.T) {
			for _, name := range cases {
				t.Run(name, func(t *testing.T) {
					c := loadTQ8Case(t, name)
					if codes := caseErrorCodes(t, version, c); len(codes) > 0 {
						runner := "TestSignPolicyMatchesTrustedQSL"
						if own, ok := tq8OwnTestCases[name]; ok {
							runner = own
						}
						t.Skipf("TrustedQSL reports error codes %v for this case: %s runs it", codes, runner)
					}
					if id, ok := tq8KnownGaps[name]; ok {
						t.Skipf("known gap %s", id)
					}
					cs := newCaseSigner(t, version, c)
					if _, ok := tq8StoreDifferences[name]; ok {
						out, rep, err := cs.sign(t, 1)
						cs.checkRun(t, 1, out, rep, err)
						return
					}
					for n := 1; n <= len(c.Runs); n++ {
						out, rep, err := cs.sign(t, n)
						cs.checkRun(t, n, out, rep, err)
						cs.checkStore(t, n)
					}
				})
			}
		})
	}
}

// tq8PolicyCases are the cases TestSignPolicyMatchesTrustedQSL signs.
var tq8PolicyCases = []string{
	"first-freq", "first-baddate", "first-nocall", "junk", "daterange",
	"daterange-filter", "restart", "dupe-same", "dupe-changed", "freq-nonband",
}

// TestSignPolicyMatchesTrustedQSL signs cases with invalid, out-of-range,
// date-filtered and duplicate QSOs and compares every QSO's outcome, the
// records and the store with what TrustedQSL did, including the text of its
// custom errors. tq8Exceptions and tq8MessageDifferences list the only
// differences allowed. Each entry must name a QSO of one of this
// test's cases, and each case's subtest must apply its own entries, so a
// run of one case does not depend on the others.
func TestSignPolicyMatchesTrustedQSL(t *testing.T) {
	for k, e := range tq8Exceptions {
		if !slices.Contains(tq8PolicyCases, k.Case) {
			t.Errorf("tq8Exceptions entry %+v (%s) names a case this test does not run", k, e.Reason)
			continue
		}
		most := 0
		for _, run := range loadTQ8Case(t, k.Case).Runs {
			most = max(most, len(readADIFQSOs(t, run.ADIF)))
		}
		if k.Index < 0 || k.Index >= most {
			t.Errorf("tq8Exceptions entry %+v (%s): case %s has at most %d QSOs per run", k, e.Reason, k.Case, most)
		}
	}
	for k, d := range tq8MessageDifferences {
		if d.TQSL == d.Gabbi {
			t.Errorf("tq8MessageDifferences entry %+v: the texts are equal, remove the entry", k)
		}
		if _, ok := tq8Exceptions[tq8Exception{k.Case, k.Index}]; ok {
			t.Errorf("tq8MessageDifferences entry %+v shares its case and index with a tq8Exceptions entry: "+
				"an exception is a QSO TrustedQSL signs, a message difference is one it rejects", k)
		}
		if !slices.Contains(tq8PolicyCases, k.Case) {
			t.Errorf("tq8MessageDifferences entry %+v names a case this test does not run", k)
			continue
		}
		runs := loadTQ8Case(t, k.Case).Runs
		if k.Run < 1 || k.Run > len(runs) {
			t.Errorf("tq8MessageDifferences entry %+v: case %s has %d runs", k, k.Case, len(runs))
			continue
		}
		if n := len(readADIFQSOs(t, runs[k.Run-1].ADIF)); k.Index < 0 || k.Index >= n {
			t.Errorf("tq8MessageDifferences entry %+v: run %d of %s has %d QSOs", k, k.Run, k.Case, n)
		}
	}
	for _, version := range fixtureVersions() {
		t.Run(version, func(t *testing.T) {
			for _, name := range tq8PolicyCases {
				t.Run(name, func(t *testing.T) {
					c := loadTQ8Case(t, name)
					cs := newCaseSigner(t, version, c)
					cs.used = map[tq8Exception]bool{}
					cs.usedMsg = map[tq8Message]bool{}
					for n := 1; n <= len(c.Runs); n++ {
						out, rep, err := cs.sign(t, n)
						cs.checkRun(t, n, out, rep, err)
						cs.checkStore(t, n)
					}
					for k, e := range tq8Exceptions {
						if k.Case == name && !cs.used[k] {
							t.Errorf("tq8Exceptions entry %+v (%s) matched no QSO of this case", k, e.Reason)
						}
					}
					for k := range tq8MessageDifferences {
						if k.Case == name && !cs.usedMsg[k] {
							t.Errorf("tq8MessageDifferences entry %+v matched no QSO of this case", k)
						}
					}
				})
			}
		})
	}
}

// TestSignDupeStoreAgainstTrustedQSL shows, for each case and run in
// tq8StoreDifferences, what TrustedQSL did (read from the fixture's .events
// and .db) next to what go-gabbi does.
//
// TrustedQSL never changes or removes a stored row. Its delete statement,
// "DELETE QSOs WHERE tContact = ?;", is not valid SQL
// (tqslconvert.cpp:513), its callers ignore the failure (1853, 1941), and
// its insert is INSERT OR IGNORE (484). So a QSO whose station only gained
// or lost a field is signed again on every run, and a legacy row stays.
// go-gabbi deletes and replaces, as the comment at tqslconvert.cpp:1940
// says was intended, as DupeStore documents.
func TestSignDupeStoreAgainstTrustedQSL(t *testing.T) {
	const (
		key    = "KF0TST20MW1AW14.250CW2026-11-0115:30:00Z"
		keyNew = "KF0TST20MK1NEW14.250CW2026-11-0215:30:00Z"
		legacy = "4EM10DHNA-0017TRAVISTX20MW1AW14.250CW2026-11-0115:30:00Z3039"
	)
	S, D := Signed, Duplicate
	for _, version := range fixtureVersions() {
		t.Run(version, func(t *testing.T) {
			// The details TrustedQSL stores for the station with IOTA, and
			// for the station without it.
			withIOTA := readDB(t, version, "dupe-same", 1)[key]
			noIOTA := readDB(t, version, "dupe-gained-seed", 1)[key]
			if withIOTA == "" || noIOTA == "" || withIOTA == noIOTA {
				t.Fatalf("fixture details: with IOTA %q, without %q", withIOTA, noIOTA)
			}
			tests := []struct {
				name string
				// tqsl is TrustedQSL's outcomes per run; its .db holds
				// tqslDB after every run.
				tqsl   [][]Outcome
				tqslDB map[string]string
				// gabbi is go-gabbi's outcomes per run; its store holds
				// gabbiStore after every run.
				gabbi      [][]Outcome
				gabbiStore map[string]string
			}{
				{
					// The station gained IOTA. TrustedQSL keeps the old row
					// and signs every time. go-gabbi stores the new details,
					// so the repeat is a duplicate.
					name:       "dupe-gained",
					tqsl:       [][]Outcome{{S}, {S}, {S}},
					tqslDB:     map[string]string{key: noIOTA},
					gabbi:      [][]Outcome{{S}, {D}, {D}},
					gabbiStore: map[string]string{key: withIOTA},
				},
				{
					// The station lost IOTA: the same, the other way round.
					name:       "dupe-lost",
					tqsl:       [][]Outcome{{S}, {S}},
					tqslDB:     map[string]string{key: withIOTA},
					gabbi:      [][]Outcome{{S}, {D}},
					gabbiStore: map[string]string{key: noIOTA},
				},
				{
					// A legacy hit is a duplicate in both. TrustedQSL keeps
					// the legacy row and adds the current key; go-gabbi
					// removes the legacy row.
					name:       "dupe-legacy",
					tqsl:       [][]Outcome{{D, S}},
					tqslDB:     map[string]string{legacy: "1", key: withIOTA, keyNew: withIOTA},
					gabbi:      [][]Outcome{{D, S}},
					gabbiStore: map[string]string{key: withIOTA, keyNew: withIOTA},
				},
				{
					// Legacy and current keys both stored. TrustedQSL's
					// INSERT OR IGNORE leaves the current row's old grid;
					// go-gabbi removes the legacy row and replaces the
					// current one. Run 2 is a duplicate in both: TrustedQSL
					// through the legacy key, go-gabbi through the current
					// key with the same details.
					name:       "dupe-legacy-current",
					tqsl:       [][]Outcome{{D}, {D}},
					tqslDB:     map[string]string{legacy: "1", key: strings.Replace(withIOTA, "EM10DH", "EM11DH", 1)},
					gabbi:      [][]Outcome{{D}, {D}},
					gabbiStore: map[string]string{key: withIOTA},
				},
			}
			rows := map[string]bool{}
			for _, tt := range tests {
				rows[tt.name] = true
			}
			for name := range tq8StoreDifferences {
				if !rows[name] {
					t.Errorf("tq8StoreDifferences[%q] has no row in this test", name)
				}
			}
			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					if _, ok := tq8StoreDifferences[tt.name]; !ok {
						t.Fatalf("%s is not in tq8StoreDifferences", tt.name)
					}
					c := loadTQ8Case(t, tt.name)
					if len(c.Runs) != len(tt.tqsl) {
						t.Fatalf("case has %d runs, table %d", len(c.Runs), len(tt.tqsl))
					}
					cs := newCaseSigner(t, version, c)
					for i := range c.Runs {
						n := i + 1
						var tqsl []Outcome
						for _, o := range fixtureOutcomes(readEvents(t, version, c.Name, n)) {
							tqsl = append(tqsl, o.Outcome)
						}
						if !slices.Equal(tqsl, tt.tqsl[i]) {
							t.Errorf("run %d: TrustedQSL outcomes %v, table says %v", n, tqsl, tt.tqsl[i])
						}
						if db := readDB(t, version, c.Name, n); !maps.Equal(db, tt.tqslDB) {
							t.Errorf("run %d: TrustedQSL .db %q, table says %q", n, db, tt.tqslDB)
						}

						_, rep, err := cs.sign(t, n)
						var gabbi []Outcome
						for _, r := range rep.Results {
							gabbi = append(gabbi, r.Outcome)
						}
						if !slices.Equal(gabbi, tt.gabbi[i]) {
							t.Errorf("run %d: go-gabbi outcomes %v, want %v", n, gabbi, tt.gabbi[i])
						}
						if slices.Contains(tt.gabbi[i], Signed) {
							if err != nil || !rep.Commit {
								t.Errorf("run %d: Sign = %v, Commit %t, want nil and Commit", n, err, rep.Commit)
							}
						} else if !errors.Is(err, ErrNoQSOs) || rep.Commit {
							t.Errorf("run %d: Sign = %v, Commit %t, want ErrNoQSOs and no Commit", n, err, rep.Commit)
						}
						if !maps.Equal(cs.store.m, tt.gabbiStore) {
							t.Errorf("run %d: go-gabbi store %q, want %q", n, cs.store.m, tt.gabbiStore)
						}
					}
				})
			}
		})
	}
}

// TestSignDeferredStationMatchesTrustedQSL: a chained mode map whose second
// step fails. TrustedQSL returns the tCERT, fails the repeated mode mapping,
// and owes the tSTATION to the next QSO, where it carries that QSO's
// CERT_UID (tqslconvert.cpp:1571-1576, 1408-1437, 1813-1816).
func TestSignDeferredStationMatchesTrustedQSL(t *testing.T) {
	for _, version := range fixtureVersions() {
		t.Run(version, func(t *testing.T) {
			cs := newCaseSigner(t, version, loadTQ8Case(t, "deferred-station"))
			out, rep, err := cs.sign(t, 1)
			cs.checkRun(t, 1, out, rep, err)
			cs.checkStore(t, 1)
		})
	}
}

// caseSigner signs the runs of one case in order. The duplicate store
// carries over from run to run, as in the harness.
type caseSigner struct {
	version string
	c       tq8Case
	cfg     *Config
	creds   []Credential
	store   *mapStore
	// used, when set, records the tq8Exceptions entries checkRun applies.
	used map[tq8Exception]bool
	// usedMsg, when set, records the tq8MessageDifferences entries checkRun applies.
	usedMsg map[tq8Message]bool
}

func newCaseSigner(t *testing.T, version string, c tq8Case) *caseSigner {
	t.Helper()
	cs := &caseSigner{version: version, c: c, cfg: loadTestConfig(t, "config-11.35.xml"), store: newMapStore()}
	modeMap := map[string]string{}
	for _, m := range c.ModeMap {
		modeMap[m[0]] = m[1]
	}
	cs.cfg = withModeMap(t, cs.cfg, modeMap)
	for _, f := range c.Certs {
		cs.creds = append(cs.creds, newTestCredentialWith(t, f))
	}
	for _, kv := range c.Seeds {
		cs.store.m[kv[0]] = kv[1]
	}
	return cs
}

// sign signs run n (from 1) with Compliant. The store is rolled back when
// the case does not commit the run.
func (cs *caseSigner) sign(t *testing.T, n int) ([]byte, Report, error) {
	t.Helper()
	run := cs.c.Runs[n-1]
	before := maps.Clone(cs.store.m)
	var out bytes.Buffer
	rep, err := Sign(context.Background(), &out, cs.cfg, cs.creds, cs.c.Station, slices.Values(readADIFQSOs(t, run.ADIF)), SignOptions{
		Action:  Compliant,
		Dupes:   cs.store,
		From:    cs.c.From,
		To:      cs.c.To,
		Restart: run.AllowDupes,
		Ident:   Ident{Program: "go-gabbi-fixture", Version: cs.version},
	})
	if !run.Commit {
		cs.store.m = before
	}
	return out.Bytes(), rep, err
}

// checkStore compares the store with run n's .db.
func (cs *caseSigner) checkStore(t *testing.T, n int) {
	t.Helper()
	if want := readDB(t, cs.version, cs.c.Name, n); !maps.Equal(cs.store.m, want) {
		t.Errorf("run %d: duplicate store\n got %q\nwant %q", n, cs.store.m, want)
	}
}

// fixtureOutcome is what TrustedQSL did with one QSO.
type fixtureOutcome struct {
	Outcome Outcome
	Event   fixtureEvent
	// Record is the index of the QSO's tCONTACT in the .gabbi file, or -1.
	Record int
}

// fixtureOutcomes returns one outcome per input QSO, in input order. Each
// QSO gives exactly one REC tCONTACT or one ERR; ERR 23 is the harness
// loading a key and is skipped. ERR 37 is Duplicate, ERR 36 (the date
// filter) is OutOfRange, and any other ERR is Failed.
func fixtureOutcomes(events []fixtureEvent) []fixtureOutcome {
	var out []fixtureOutcome
	records := 0
	for _, e := range events {
		switch {
		case e.Rec == "tCONTACT":
			out = append(out, fixtureOutcome{Outcome: Signed, Event: e, Record: records})
		case e.Rec != "":
		case e.Code == 23:
		case e.Code == 37:
			out = append(out, fixtureOutcome{Outcome: Duplicate, Event: e, Record: -1})
		case e.Code == 36:
			out = append(out, fixtureOutcome{Outcome: OutOfRange, Event: e, Record: -1})
		default:
			out = append(out, fixtureOutcome{Outcome: Failed, Event: e, Record: -1})
		}
		if e.Rec != "" {
			records++
		}
	}
	return out
}

// checkMessage compares go-gabbi's Detail for QSO i of run n with the custom
// text of the TrustedQSL error that rejected it, allowing the difference
// listed in tq8MessageDifferences.
func (cs *caseSigner) checkMessage(t *testing.T, n, i int, custom string, r Result) {
	t.Helper()
	var qe *QSOError
	if !errors.As(r.Err, &qe) {
		t.Errorf("run %d: Results[%d].Err = %v, want a *QSOError with Detail %q (TrustedQSL)", n, i, r.Err, custom)
		return
	}
	key := tq8Message{cs.c.Name, n, i}
	d, ok := tq8MessageDifferences[key]
	if !ok {
		if qe.Detail != custom {
			t.Errorf("run %d: Results[%d] Detail %q, want TrustedQSL's text %q", n, i, qe.Detail, custom)
		}
		return
	}
	switch {
	case d.TQSL != custom:
		t.Errorf("run %d: QSO %d: tq8MessageDifferences holds TrustedQSL text %q, the fixture has %q", n, i, d.TQSL, custom)
	case qe.Detail == custom:
		t.Errorf("run %d: QSO %d: Detail now equals TrustedQSL's text %q: remove the tq8MessageDifferences entry", n, i, custom)
	case qe.Detail != d.Gabbi:
		t.Errorf("run %d: QSO %d: Detail %q, want %q (TrustedQSL %q; %s)", n, i, qe.Detail, d.Gabbi, custom, d.Reason)
	}
}

// checkRun compares the result of signing run n with the fixture: each QSO's
// outcome, the Sign error, Commit and the records. A QSO in tq8Exceptions
// must be Failed, and its tCONTACT is left out of the expected records.
func (cs *caseSigner) checkRun(t *testing.T, n int, out []byte, rep Report, err error) {
	t.Helper()
	want := fixtureOutcomes(readEvents(t, cs.version, cs.c.Name, n))
	var drop []int
	for i := range want {
		key := tq8Exception{cs.c.Name, i}
		e, ok := tq8Exceptions[key]
		if !ok {
			continue
		}
		if cs.used != nil {
			cs.used[key] = true
		}
		if want[i].Outcome != Signed {
			t.Fatalf("run %d: exception for QSO %d, which TrustedQSL does not sign (%s)", n, i, e.Reason)
		}
		if i < len(rep.Results) {
			var qe *QSOError
			if !errors.As(rep.Results[i].Err, &qe) || qe.Field != e.Field {
				t.Errorf("run %d: excepted QSO %d: Err = %v, want a *QSOError on %s (%s)", n, i, rep.Results[i].Err, e.Field, e.Reason)
			}
		}
		drop = append(drop, want[i].Record)
		want[i] = fixtureOutcome{Outcome: Failed, Record: -1}
		t.Logf("run %d: QSO %d expected to fail: %s", n, i, e.Reason)
	}
	if len(rep.Results) != len(want) {
		t.Fatalf("run %d: %d results, want %d (%+v)", n, len(rep.Results), len(want), rep.Results)
	}
	counts := map[Outcome]int{}
	for i, w := range want {
		r := rep.Results[i]
		counts[w.Outcome]++
		if r.Index != i || r.Outcome != w.Outcome {
			t.Errorf("run %d: Results[%d] = index %d, %v (%v), want %v (TrustedQSL %+v)", n, i, r.Index, r.Outcome, r.Err, w.Outcome, w.Event)
		}
		if w.Outcome == Failed && w.Event.Code == 4 {
			if cs.usedMsg != nil {
				cs.usedMsg[tq8Message{cs.c.Name, n, i}] = true
			}
			if r.Outcome == Failed {
				cs.checkMessage(t, n, i, w.Event.Custom, r)
			}
		}
		if w.Event.Code == 29 && !errors.Is(r.Err, ErrDateRange) {
			t.Errorf("run %d: Results[%d].Err = %v, want ErrDateRange for TrustedQSL error 29", n, i, r.Err)
		}
	}
	if rep.Signed != counts[Signed] || rep.Duplicates != counts[Duplicate] || rep.OutOfRange != counts[OutOfRange] || rep.Failed != counts[Failed] {
		t.Errorf("run %d: report counts %+v, want %v", n, rep, counts)
	}
	if counts[Signed] == 0 {
		if !errors.Is(err, ErrNoQSOs) {
			t.Fatalf("run %d: Sign error = %v, want ErrNoQSOs (nothing signed)", n, err)
		}
	} else if err != nil {
		t.Fatalf("run %d: Sign error: %v (report %+v)", n, err, rep)
	}
	if rep.Commit != (counts[Signed] > 0) {
		t.Errorf("run %d: report Commit = %t, want %t", n, rep.Commit, counts[Signed] > 0)
	}

	goldBytes := readTestdata(t, fmt.Sprintf("tq8/%s/%s.%d.gabbi", cs.version, cs.c.Name, n))
	goldRecs := parseGAbbI(t, goldBytes)
	goldCerts := verifyGoldenCerts(t, goldBytes, goldRecs)
	if len(goldCerts) == 0 {
		t.Fatalf("run %d: golden fixture has no tCERT records", n)
	}
	verifyContactSignatures(t, "golden", goldRecs, goldCerts)
	var wantRecs []gRecord
	for i, r := range goldRecs {
		if !slices.Contains(drop, i) {
			wantRecs = append(wantRecs, r)
		}
	}

	gotRecs := parseGAbbI(t, out)
	compareGAbbIRecords(t, gotRecs, wantRecs)
	gotCerts := parseRecordCerts(t, "go-gabbi", gotRecs)
	if len(gotCerts) != len(goldCerts) {
		t.Fatalf("run %d: go-gabbi emitted %d tCERT records, want %d", n, len(gotCerts), len(goldCerts))
	}
	for j := range goldCerts {
		gc, wc := gotCerts[j], goldCerts[j]
		if gc.Callsign != wc.Callsign || gc.DXCC != wc.DXCC ||
			gc.QSONotBefore != wc.QSONotBefore || gc.QSONotAfter != wc.QSONotAfter {
			t.Errorf("run %d: go-gabbi tCERT %d = (%s, DXCC %d, %s..%s), want (%s, DXCC %d, %s..%s)",
				n, j+1, gc.Callsign, gc.DXCC, gc.QSONotBefore, gc.QSONotAfter,
				wc.Callsign, wc.DXCC, wc.QSONotBefore, wc.QSONotAfter)
		}
	}
	verifyContactSignatures(t, "go-gabbi", gotRecs, gotCerts)
}

// parseRecordCerts decodes every tCERT record's CERTIFICATE field into a
// parsed ARRL Certificate, preserving document order.
func parseRecordCerts(t *testing.T, label string, recs []gRecord) []*Certificate {
	t.Helper()
	var certs []*Certificate
	for _, r := range recs {
		if r.Type != "tCERT" {
			continue
		}
		uid := r.uid(t, "CERT_UID")
		b64, ok := r.get("CERTIFICATE")
		if !ok {
			t.Fatalf("%s tCERT %d has no CERTIFICATE field", label, uid)
		}
		der, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(b64, "\n", ""))
		if err != nil {
			t.Fatalf("%s decode tCERT %d base64: %v", label, uid, err)
		}
		x509Cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("%s parse tCERT %d x509: %v", label, uid, err)
		}
		parsed, err := ParseCertificate(x509Cert)
		if err != nil {
			t.Fatalf("%s ParseCertificate tCERT %d: %v", label, uid, err)
		}
		certs = append(certs, parsed)
	}
	return certs
}

// verifyGoldenCerts parses every tCERT in goldRecs, checks that recCert(cert, uid)
// reproduces the exact raw tCERT bytes in goldBytes, and returns the parsed certificates.
func verifyGoldenCerts(t *testing.T, goldBytes []byte, goldRecs []gRecord) []*Certificate {
	t.Helper()
	rawCerts := extractRawCertRecords(t, goldBytes)
	certs := parseRecordCerts(t, "golden", goldRecs)
	if len(certs) != len(rawCerts) {
		t.Fatalf("parsed %d tCERT records, extracted %d raw tCERT records", len(certs), len(rawCerts))
	}
	certIdx := 0
	for _, r := range goldRecs {
		if r.Type != "tCERT" {
			continue
		}
		uid := r.uid(t, "CERT_UID")
		wantRaw := rawCerts[certIdx]
		gotRaw := recCert(certs[certIdx], uid)
		if gotRaw != wantRaw {
			t.Errorf("tCERT %d: recCert differs from golden bytes\ngot:\n%q\nwant:\n%q", uid, gotRaw, wantRaw)
		}
		certIdx++
	}
	return certs
}

// extractRawCertRecords slices each "<Rec_Type:5>tCERT\n...<eor>\n" block verbatim
// from raw GAbbI output so recCert can be compared byte-for-byte.
func extractRawCertRecords(t *testing.T, data []byte) []string {
	t.Helper()
	const startMarker = "<Rec_Type:5>tCERT\n"
	const endMarker = "<eor>\n"
	s := string(data)
	var out []string
	for {
		i := strings.Index(s, startMarker)
		if i < 0 {
			break
		}
		s = s[i:]
		j := strings.Index(s, endMarker)
		if j < 0 {
			t.Fatal("unterminated tCERT record in golden bytes")
		}
		end := j + len(endMarker)
		out = append(out, s[:end])
		s = s[end:]
	}
	return out
}

// verifyContactSignatures verifies every tCONTACT record's RSA-1024 SHA-1 signature
// against the public certificate in certs whose QSO date range covers QSO_DATE.
func verifyContactSignatures(t *testing.T, label string, recs []gRecord, certs []*Certificate) {
	t.Helper()
	for idx, r := range recs {
		if r.Type != "tCONTACT" {
			continue
		}
		qsoDateStr, ok := r.get("QSO_DATE")
		if !ok {
			t.Fatalf("%s record %d: tCONTACT has no QSO_DATE", label, idx)
		}
		qsoDate, err := ParseDate(qsoDateStr)
		if err != nil {
			t.Fatalf("%s record %d: bad QSO_DATE %q: %v", label, idx, qsoDateStr, err)
		}
		signData, ok := r.get("SIGNDATA")
		if !ok {
			t.Fatalf("%s record %d: tCONTACT has no SIGNDATA", label, idx)
		}
		sigB64, ok := r.get("SIGN_LOTW_V2.0")
		if !ok {
			t.Fatalf("%s record %d: tCONTACT has no SIGN_LOTW_V2.0", label, idx)
		}
		sigBytes, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(sigB64, "\n", ""))
		if err != nil {
			t.Fatalf("%s record %d: decode signature base64: %v", label, idx, err)
		}
		var signer *Certificate
		for _, c := range certs {
			if qsoDate.Compare(c.QSONotBefore) >= 0 && qsoDate.Compare(c.QSONotAfter) <= 0 {
				signer = c
				break
			}
		}
		if signer == nil {
			t.Fatalf("%s record %d: no certificate covers QSO_DATE %s", label, idx, qsoDateStr)
		}
		pub, ok := signer.X509.PublicKey.(*rsa.PublicKey)
		if !ok {
			t.Fatalf("%s record %d: certificate key is not RSA", label, idx)
		}
		if pub.N.BitLen() != 1024 {
			t.Fatalf("%s record %d: RSA key is %d bits, want 1024", label, idx, pub.N.BitLen())
		}
		digest := sha1.Sum([]byte(signData))
		if err := rsa.VerifyPKCS1v15(pub, crypto.SHA1, digest[:], sigBytes); err != nil {
			t.Errorf("%s record %d (CALL=%s, QSO_DATE=%s): RSA-SHA1 signature verification failed: %v",
				label, idx, fieldVal(r, "CALL"), qsoDateStr, err)
		}
	}
}

func fieldVal(r gRecord, name string) string {
	v, _ := r.get(name)
	return v
}

// compareGAbbIRecords compares got against want for record types, order, UIDs,
// field names, types, lengths, MODE, and SIGNDATA. It excludes only the
// intentionally different TQSL_IDENT tail, dynamic CERTIFICATE bytes, and
// dynamic signature bytes (while still checking signature field name, type,
// and encoded length).
func compareGAbbIRecords(t *testing.T, got, want []gRecord) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("record count = %d (%v), want %d (%v)",
			len(got), recordTypes(got), len(want), recordTypes(want))
	}
	for i := range want {
		gr, wr := got[i], want[i]
		if gr.Type != wr.Type {
			t.Fatalf("record %d: type = %q, want %q (all got=%v want=%v)",
				i, gr.Type, wr.Type, recordTypes(got), recordTypes(want))
		}
		if len(gr.Fields) != len(wr.Fields) {
			t.Fatalf("record %d (%s): field count = %d, want %d\ngot:  %v\nwant: %v",
				i, wr.Type, len(gr.Fields), len(wr.Fields), gr.Fields, wr.Fields)
		}
		for j := range wr.Fields {
			gf, wf := gr.Fields[j], wr.Fields[j]
			if gf.name != wf.name {
				t.Fatalf("record %d (%s) field %d: name = %q, want %q",
					i, wr.Type, j, gf.name, wf.name)
			}
			if gf.typ != wf.typ {
				t.Errorf("record %d (%s) field %s: type = %q, want %q",
					i, wr.Type, wf.name, gf.typ, wf.typ)
			}
			switch wf.name {
			case "TQSL_IDENT":
				// Intentionally different tail (no "Source: ... Writer: ...").
				allow := "AllowDupes: " + strconv.FormatBool(strings.Contains(wf.value, "AllowDupes: true"))
				if !strings.Contains(gf.value, "Config: V11.35") || !strings.Contains(gf.value, allow) {
					t.Errorf("record %d TQSL_IDENT = %q, missing expected config/dupes fields (%s)", i, gf.value, allow)
				}
			case "CERTIFICATE":
				// Dynamic per-run certificate bytes; parsed and checked by parseRecordCerts.
				if len(gf.value) == 0 {
					t.Errorf("record %d CERTIFICATE is empty", i)
				}
			case "SIGN_LOTW_V2.0":
				// Dynamic per-key signature bytes, but RSA-1024 BIO_f_base64 length must match.
				if len(gf.value) != len(wf.value) {
					t.Errorf("record %d (%s) %s: length = %d, want %d",
						i, wr.Type, wf.name, len(gf.value), len(wf.value))
				}
			default:
				if len(gf.value) != len(wf.value) || gf.value != wf.value {
					t.Errorf("record %d (%s) field %s: got %q (len %d), want %q (len %d)",
						i, wr.Type, wf.name, gf.value, len(gf.value), wf.value, len(wf.value))
				}
			}
		}
	}
}

// TestStationWithoutStateSigns: TrustedQSL's library signs a US station with
// no state (the editor stops its first Next, apps/tqslwiz.cpp:1199-1206).
// go-gabbi must produce the same records, and must say which field is
// unselected.
func TestStationWithoutStateSigns(t *testing.T) {
	for _, version := range fixtureVersions() {
		t.Run(version, func(t *testing.T) {
			c := loadTQ8Case(t, "station-us-nostate")
			cs := newCaseSigner(t, version, c)
			if got, err := cs.cfg.UnselectedStationFields(c.Station); err != nil || !slices.Equal(got, []string{"US_STATE"}) {
				t.Fatalf("UnselectedStationFields = %q, %v, want [US_STATE]", got, err)
			}
			out, rep, err := cs.sign(t, 1)
			cs.checkRun(t, 1, out, rep, err)
			cs.checkStore(t, 1)
		})
	}
}
