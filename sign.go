package gabbi

import (
	"bytes"
	"context"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"iter"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Action chooses what Sign does with duplicates and bad QSOs. The values
// match tqsl's -a option.
type Action int

const (
	// Compliant reports bad and duplicate QSOs, skips them and signs the
	// rest, like tqsl -a compliant.
	Compliant Action = iota
	// Abort stops at the first bad or duplicate QSO, like tqsl -a abort.
	Abort
	// All skips bad and out-of-range QSOs and permits duplicates, like
	// tqsl -a all. Duplicates require a second pass; see [Sign].
	All
)

// DupeStore holds the QSOs already signed, keyed by [DupeKey], with the
// [StationDetails] they were signed with as the value. It mirrors the table
// TrustedQSL keeps in uploaded.db (tqslconvert.cpp:765-782). Keys written by
// older TrustedQSL versions have the [LegacyDupeKey] form.
//
// Sign deletes and replaces rows where TrustedQSL never changes one. When a
// QSO's station only gained or lost a field, Sign signs it and replaces its
// row, so the next run reports a duplicate. On a legacy key, Sign deletes
// the legacy row and stores the current key, replacing any value there.
// TrustedQSL's comment says it means to do the same
// (tqslconvert.cpp:1940), but its delete is not valid SQL (513), its callers
// ignore the failure (1853, 1941) and its insert is INSERT OR IGNORE (484).
// TrustedQSL therefore signs such a QSO again on every run and keeps legacy
// rows. A store shared with TrustedQSL's uploaded.db will see the
// difference.
//
// The caller owns the transaction. Begin one before calling Sign and commit
// it only when the [Report] says Commit; otherwise roll it back. Errors
// returned by the store stop the run.
type DupeStore interface {
	// Get returns the details stored under key, and whether key exists.
	Get(ctx context.Context, key string) (details string, found bool, err error)
	// Put stores details under key, replacing any value.
	Put(ctx context.Context, key, details string) error
	// Delete removes key. Removing a missing key is not an error.
	Delete(ctx context.Context, key string) error
}

// SignOptions controls [Sign].
type SignOptions struct {
	// Action chooses how bad and duplicate QSOs are handled.
	Action Action
	// Now is the time used for the certificate expiry check. The zero
	// value means time.Now().
	Now time.Time
	// From and To limit the QSO dates signed, inclusive at both ends and by
	// UTC date. A zero Date leaves that end open. QSOs outside the range
	// are counted as OutOfRange and skipped, under every Action.
	From, To Date
	// Dupes is the duplicate store. With a nil store no duplicate check is
	// made, although the ident still says "AllowDupes: false" unless
	// Restart is set.
	Dupes DupeStore
	// Ident names the program in the TQSL_IDENT record. Its AllowDupes
	// field is ignored: Sign sets it to Restart.
	Ident Ident
	// Normalize is passed to [Config.NormalizeQSO] for every QSO.
	Normalize NormalizeOptions
	// Restart marks the second pass after [ErrRestart]. It signs eligible QSOs
	// without touching the store, writes "AllowDupes: true" in the ident,
	// and skips bad and out-of-range QSOs whatever the Action.
	Restart bool
}

// Outcome is what happened to one QSO.
type Outcome int

const (
	// Signed means a tCONTACT record was written.
	Signed Outcome = iota
	// Duplicate means the store already held the QSO. Nothing was written
	// for it beyond any tCERT and tSTATION it needed.
	Duplicate
	// OutOfRange means the QSO date was outside SignOptions.From and To.
	// Nothing was written for it. Its error wraps ErrDateRange, as does a
	// Failed QSO whose date no certificate covers.
	OutOfRange
	// Failed means the QSO could not be signed: it was invalid, no
	// certificate matched, or signing failed.
	Failed
)

// String returns the outcome's name.
func (o Outcome) String() string {
	switch o {
	case Signed:
		return "Signed"
	case Duplicate:
		return "Duplicate"
	case OutOfRange:
		return "OutOfRange"
	case Failed:
		return "Failed"
	}
	return fmt.Sprintf("Outcome(%d)", int(o))
}

// Result is the outcome of one QSO.
type Result struct {
	// Index is the 0-based position of the QSO in the input.
	Index int
	// Outcome is what happened to it.
	Outcome Outcome
	// Err is nil for Signed. Otherwise it is a [*QSOError] wrapping
	// [ErrDuplicate], [ErrDateRange] for OutOfRange, or the reason the QSO
	// failed. An OutOfRange QSO and a Failed one whose date no certificate
	// covers both wrap ErrDateRange; tell them apart by Outcome.
	Err error
	// OldDetails and NewDetails are set for a Duplicate found under the
	// current key: the station details stored with it and the current
	// ones. When they differ, the station changed since the QSO was first
	// signed, and TrustedQSL asks the user to check it.
	OldDetails, NewDetails string
}

// Report describes a Sign run.
type Report struct {
	// Results holds one entry per QSO read, in input order.
	Results []Result
	// Signed, Duplicates, OutOfRange and Failed count the Results by
	// Outcome.
	Signed, Duplicates, OutOfRange, Failed int
	// Commit says whether the caller should commit the duplicate store's
	// transaction. When it is false, roll the store back and discard the
	// output.
	Commit bool
}

// Sign signs qsos at station st into w as GAbbI records, with the duplicate
// handling and -a actions of tqsl's batch mode. Wrap w in a gzip.Writer to
// produce a .tq8 file. Sign builds its own [Writer]; see it for the record
// layout.
//
// Before reading any QSO, every credential in creds is checked as
// [NewCredential] checks it: a certificate, a signer, an RSA key of at most
// 1024 bits that matches the certificate. The first failure stops the run
// with nothing written and Commit false; it wraps [ErrNoCertificate],
// [ErrNoKey], [ErrUnsupportedKey] or [ErrCertMismatch]. An empty creds gives
// ErrNoCertificate. opt.Ident is checked as [Writer] checks it, with AllowDupes
// set to opt.Restart as the record will be written. A non-zero opt.From or
// opt.To that is not a real date gives an error wrapping [ErrInvalidDate].
// Both leave nothing written.
//
// Then, for each QSO, in order:
//
//  1. NUL bytes, ADIF field lengths and a date outside years 1 to 9999
//     are checked, the last two as TrustedQSL's reader checks them
//     (adif.cpp:448-459, tqslconvert.cpp:1012-1016). TrustedQSL returns
//     the TQSL_IDENT record once a record passes these checks
//     (tqslconvert.cpp:1228-1229), so Sign writes the ident here if it
//     has not yet. That QSO gets no band inference
//     ([NormalizeOptions].FirstRecord), even if it then fails.
//  2. The required fields are checked (tqslconvert.cpp:1343-1371).
//  3. The date filter From and To is applied (tqslconvert.cpp:1374-1388). A
//     QSO outside it is OutOfRange.
//  4. The values are checked and normalized with [Config.NormalizeQSO]
//     (tqslconvert.cpp:1390-1490).
//  5. A credential is chosen as find_matching_cert does
//     (tqslconvert.cpp:571-599, called at 1537): the first one in creds
//     whose certificate callsign equals st.Call ignoring case, whose DXCC
//     entity equals st.DXCC and whose QSO date range holds the QSO date.
//     Expired certificates (X.509 NotAfter before the UTC date of Now) and
//     certificates superseded by another one in creds are left out first,
//     as tqsl's certificate list leaves them out
//     (openssl_cert.cpp:853-906, 991-1075). The superseded check compares
//     the issuer text and the full serial of the older certificate;
//     TrustedQSL compares the serial as a C long and reads one outside it as
//     -1 (openssl_cert.cpp:1064-1066). The issuer text has the gap in
//     attribute names that [BuildRequest] describes. No match gives
//     [ErrCertMismatch], or [ErrDateRange] when one matched all but the
//     date.
//  6. The QSO is signed. Any tCERT or tSTATION record it needs is written
//     even if signing then fails or the QSO turns out to be a duplicate,
//     as tqsl writes them before it signs. When the mode mapping that
//     TrustedQSL repeats after returning a tCERT fails, only the tCERT is
//     written and the tSTATION goes out with the next QSO
//     (tqslconvert.cpp:1571-1576, 1813-1816).
//  7. Unless Restart is set or Dupes is nil, the store is checked as
//     tqslconvert.cpp:1820-1967 does it, with the differences in store
//     writes that [DupeStore] describes. A duplicate is not written.
//  8. The tCONTACT record is written.
//
// The Action then decides what happens next:
//
//   - Compliant skips bad and duplicate QSOs and goes on.
//   - Abort stops at the first bad or duplicate QSO and returns a
//     [*QSOError] for it. Because Sign streams, part of the output is
//     already in w: write to a buffer or a temporary file and discard it.
//     Roll back the store.
//   - All skips bad QSOs and reads the whole input. If it found any
//     duplicate, it returns [ErrRestart]. Discard the output, roll back the
//     store and call Sign again with the same input and Restart set. That
//     pass signs every QSO and does not touch the store. qsos must
//     therefore be replayable. Without duplicates the first pass is final.
//
// OutOfRange QSOs are skipped under every Action and never stop a run.
//
// # Errors
//
// Go has no exceptions. The error result plays that part, and
// [errors.Is] and [errors.As] are how a caller "catches" a kind of error
// and reads its details. go-gabbi returns no exit status. The table maps
// tqsl's exit statuses onto what Sign returns:
//
//	tqsl  meaning                         Sign
//	0     all signed                      nil, with zero Duplicates, Failed and OutOfRange
//	8     nothing signed                  ErrNoQSOs: empty input, or every QSO was a
//	                                      duplicate, out of range or bad
//	9     some suppressed (compliant)     nil, with nonzero Report counts
//	14    abort on a duplicate            *QSOError wrapping ErrDuplicate
//	                                      (apps/tqsl.cpp:2565-2573)
//	8     abort stopped on a bad QSO      *QSOError wrapping ErrInvalidQSO, ErrCertMismatch,
//	                                      ErrDateRange, ErrInvalidStation, ...
//	15    bad passphrase                  ErrPassword (from LoadPKCS12, before Sign)
//	4, 5  failure outside per-QSO checks  ErrConfig (nil or bad configuration or writer,
//	                                      or a fault found while validating the station),
//	                                      ErrInvalidIdent, ErrInvalidDate (filter dates),
//	                                      or a bad credential: ErrNoCertificate, ErrNoKey,
//	                                      ErrUnsupportedKey, ErrCertMismatch (key not the
//	                                      certificate's)
//	4     no certificate for the station  reported per QSO; see below
//	6, 7  file I/O                        the caller's writer or store error, wrapped
//	1     cancelled                       ctx.Err(), such as context.Canceled
//
// A fault in the configuration found while validating the station is not a
// fault of any one QSO, so it stops the run. The faults are a location page
// that names an undefined field, and a list field on a page the station
// reaches whose range is reversed. TrustedQSL builds every page when it loads
// the station location and fails the load on the other fault
// (location.cpp:2229-2234, 2975-2976, 3233-3237; error texts 2187-2193,
// 2065-2070). The location is loaded at apps/tqsl.cpp:6615 (-l) or 6875-6890
// (no -l), and the log is opened later, at 2286-2290. Sign likewise returns
// an error wrapping [ErrConfig] before it reads a QSO, under every Action and
// on a restart pass: the Report is zero, nothing is written to w, and the
// DupeStore is not called. An invalid station is not such a fault and is still
// reported per QSO.
//
// When no certificate that is unexpired and not superseded has the
// station's callsign and DXCC entity, the TrustedQSL application run from the
// command line exits 4 before it reads the log (apps/tqsl.cpp:2165,
// 2227-2236). Sign makes no such check up front. Each QSO that reaches the
// certificate lookup fails with ErrCertMismatch, which also wraps ErrExpired
// when only expired certificates matched. Under Compliant and All, Sign then
// returns ErrNoQSOs; under Abort it returns the *QSOError of the first failed
// QSO. A QSO whose date no matching certificate covers fails with
// ErrDateRange instead, and TrustedQSL also reports that per QSO
// (tqslconvert.cpp:1551-1554).
//
// Status 12, TrustedQSL's fallback for a status it cannot name
// (apps/tqsl.cpp:208), and 13, a locked duplicate database (2262, 2272),
// have no counterpart.
// [ErrRestart] has no tqsl status of its own: tqsl restarts by itself.
// Per-QSO problems that did not stop the run are in [Report.Results].
// Under abort, tqsl ends a run stopped by a bad QSO with numrecs 0 and
// exit 8 (apps/tqsl.cpp:2486-2490, 2539-2541, 2642-2643, 2748).
//
// A DupeStore error always stops the run, with Commit false, under every
// Action. This deliberately differs from tqsl, which under -a compliant
// and -a all counts a database error as a skipped QSO and goes on
// (apps/tqsl.cpp:2491-2524). A caller-supplied store that fails part
// way through leaves the duplicate state unknown, so go-gabbi does not
// carry on.
//
// The Report is returned with every error. Commit is true only when Sign
// returns nil: the run wrote at least one tCONTACT and did not abort, ask
// for a restart or stop on an error. tqsl likewise commits its duplicate
// database only when it wrote a record (apps/tqsl.cpp:2730-2779) and rolls
// it back otherwise (tqslconvert.cpp:542-545).
func Sign(ctx context.Context, w io.Writer, cfg *Config, creds []Credential, st Station, qsos iter.Seq[QSO], opt SignOptions) (Report, error) {
	var rep Report
	if cfg == nil {
		return rep, fmt.Errorf("%w: Sign has no configuration", ErrConfig)
	}
	if w == nil {
		return rep, fmt.Errorf("%w: Sign has no io.Writer", ErrConfig)
	}
	if _, _, err := cfg.stationFields(st); errors.Is(err, ErrConfig) {
		return rep, err
	}
	if len(creds) == 0 {
		return rep, fmt.Errorf("%w: Sign has no credentials", ErrNoCertificate)
	}
	for i, c := range creds {
		if err := checkCredential(c.Cert, c.Signer); err != nil {
			return rep, fmt.Errorf("gabbi: credential %d: %w", i, err)
		}
	}
	id := opt.Ident
	id.AllowDupes = opt.Restart
	if err := checkIdentRecord(id, cfg); err != nil {
		return rep, err
	}
	for _, f := range [...]struct {
		name string
		d    Date
	}{{"From", opt.From}, {"To", opt.To}} {
		if !f.d.IsZero() && !f.d.valid() {
			return rep, fmt.Errorf("%w: SignOptions.%s %s", ErrInvalidDate, f.name, f.d)
		}
	}
	if qsos == nil {
		return rep, ErrNoQSOs
	}
	now := opt.Now
	if now.IsZero() {
		now = time.Now()
	}
	s := &signer{
		ctx:    ctx,
		cfg:    cfg,
		st:     st,
		opt:    opt,
		wr:     NewWriter(w, cfg, id, opt.Normalize),
		creds:  usableCreds(creds, DateOf(now)),
		checks: opt.Dupes != nil && !opt.Restart,
	}
	contacts := 0
	i := 0
	for q := range qsos {
		if err := ctx.Err(); err != nil {
			return rep, fmt.Errorf("gabbi: QSO %d: %w", i, err)
		}
		r, fatal := s.one(i, q)
		if fatal != nil {
			return rep, fatal
		}
		rep.Results = append(rep.Results, r)
		switch r.Outcome {
		case Signed:
			rep.Signed++
			contacts++
		case Duplicate:
			rep.Duplicates++
		case OutOfRange:
			rep.OutOfRange++
		case Failed:
			rep.Failed++
		}
		// apps/tqsl.cpp:2486-2494: only Abort stops, and the restart pass
		// ignores errors (signtype TQSL_RESTART_ALLOW_DUPES).
		if opt.Action == Abort && !opt.Restart && (r.Outcome == Duplicate || r.Outcome == Failed) {
			return rep, r.Err
		}
		i++
	}
	// apps/tqsl.cpp:2616-2619: All with duplicates rolls back and retries.
	if opt.Action == All && !opt.Restart && rep.Duplicates > 0 {
		return rep, ErrRestart
	}
	// tqsl commits the store only when it wrote at least one record
	// (apps/tqsl.cpp:2730-2779); otherwise tqsl_endConverter rolls the
	// transaction back (tqslconvert.cpp:542-545). No tCONTACT is exit 8.
	rep.Commit = contacts > 0
	if contacts == 0 {
		return rep, ErrNoQSOs
	}
	return rep, nil
}

// signer holds the state of one Sign run.
type signer struct {
	ctx    context.Context
	cfg    *Config
	st     Station
	opt    SignOptions
	wr     *Writer
	creds  []usableCred
	checks bool // consult the duplicate store
}

// one handles the QSO at index i. A non-nil fatal error stops the run: a
// store or write error.
func (s *signer) one(i int, q QSO) (r Result, fatal error) {
	r = Result{Index: i}
	fail := func(err error) (Result, error) {
		r.Outcome, r.Err = Failed, atIndex(i, err)
		return r, nil
	}
	// TrustedQSL returns the ident once it has read a record without a
	// read error, then checks that record, which gets no band inference
	// (tqslconvert.cpp:1210-1236).
	if err := readCheckQSO(q); err != nil {
		return fail(err)
	}
	norm := s.opt.Normalize
	norm.FirstRecord = s.wr.takeFirstRecord()
	if err := s.wr.writeIdent(); err != nil {
		return r, fmt.Errorf("gabbi: QSO %d: %w", i, err)
	}
	if err := precheckQSO(q); err != nil {
		return fail(err)
	}
	// tqslconvert.cpp:1374-1388.
	d := DateOf(q.Time)
	if (!s.opt.From.IsZero() && d.Compare(s.opt.From) < 0) || (!s.opt.To.IsZero() && d.Compare(s.opt.To) > 0) {
		r.Outcome = OutOfRange
		r.Err = &QSOError{Index: i, Field: "QSO_DATE", Err: ErrDateRange,
			Detail: fmt.Sprintf("QSO date %s is outside the selected dates", d)}
		return r, nil
	}
	// The value checks (tqslconvert.cpp:1390-1490) come before the
	// certificate lookup (1537). Pass the normalized QSO to the writer so
	// it need not repeat normalization.
	n, err := s.cfg.NormalizeQSO(q, norm)
	if err != nil {
		return fail(err)
	}
	cred, err := s.pick(d)
	if err != nil {
		return fail(err)
	}
	p, err := s.wr.prepareQSO(cred, s.st, n, &q)
	if err != nil {
		if p.valid {
			// Signing failed after the preamble, which tqsl has written.
			if werr := s.wr.commit(p, false); werr != nil {
				return r, fmt.Errorf("gabbi: QSO %d: %w", i, werr)
			}
		}
		return fail(err)
	}
	if s.checks {
		dupe, old, err := s.dupeCheck(p)
		if err != nil {
			return r, fmt.Errorf("gabbi: QSO %d: duplicate store: %w", i, err)
		}
		if dupe {
			// The preamble stays, as tqsl has written it.
			if err := s.wr.commit(p, false); err != nil {
				return r, fmt.Errorf("gabbi: QSO %d: %w", i, err)
			}
			qe := &QSOError{Index: i, Field: "QSO", Err: ErrDuplicate}
			if old != nil {
				r.OldDetails, r.NewDetails = *old, p.StationDetails
				qe.Detail = fmt.Sprintf("signed before at station %q, now %q", *old, p.StationDetails)
			}
			r.Outcome, r.Err = Duplicate, qe
			return r, nil
		}
	}
	if err := s.wr.commit(p, true); err != nil {
		return r, fmt.Errorf("gabbi: QSO %d: %w", i, err)
	}
	r.Outcome = Signed
	return r, nil
}

// atIndex returns err as a *QSOError at index i.
func atIndex(i int, err error) error {
	// Only a QSOError at the top is re-indexed; a wrapped one is wrapped
	// again so the outer context is kept.
	if qe, ok := err.(*QSOError); ok { //nolint:errorlint // top level only, see above
		c := *qe
		c.Index = i
		return &c
	}
	return &QSOError{Index: i, Field: "QSO", Err: err}
}

// dupeCheck is tqslconvert.cpp:1824-1967 for a signed QSO. It reports
// whether p is a duplicate and, when found under the current key, the
// stored details.
func (s *signer) dupeCheck(p pending) (dupe bool, old *string, err error) {
	ctx, store := s.ctx, s.opt.Dupes
	key := DupeKey(p.Cert, s.cfg, p.QSO)
	legacy := LegacyDupeKey(p.Cert, p.SignData)

	// 1842-1868: TrustedQSL counts a hit on the old-style key as a
	// duplicate. Deleting that key and storing the current one is
	// go-gabbi's choice (see DupeStore); TrustedQSL's delete and insert at
	// 1853-1856 change nothing.
	if _, found, err := store.Get(ctx, legacy); err != nil {
		return false, nil, err
	} else if found {
		if err := store.Delete(ctx, legacy); err != nil {
			return false, nil, err
		}
		return true, nil, store.Put(ctx, key, p.StationDetails)
	}

	// 1881-1937: the duplicate decision on the current key.
	stored, found, err := store.Get(ctx, key)
	if err != nil {
		return false, nil, err
	}
	if found {
		if strings.EqualFold(stored, p.StationDetails) || stationChanged(stored, p.StationDetails) {
			return true, &stored, nil
		}
		// Fields were only added or removed, so the QSO is signed again
		// (1940). go-gabbi replaces the row; TrustedQSL's delete at 1941
		// fails and its insert below is ignored (see DupeStore).
		if err := store.Delete(ctx, key); err != nil {
			return false, nil, err
		}
	}
	// 1955-1966: store the QSO. TrustedQSL's INSERT OR IGNORE (484) never
	// replaces a row; Put here does.
	return false, nil, store.Put(ctx, key, p.StationDetails)
}

// stationChanged is the comparison at tqslconvert.cpp:1897-1933. Spaces are
// removed from both strings, which are split on ','. For each old entry the
// first new entry with the same "NAME:" prefix is found; the station changed
// when the two differ and the old entry has a value. An entry only in the
// new string, or only in the old one, is not a change.
func stationChanged(oldDetails, newDetails string) bool {
	olds := strings.Split(strings.ReplaceAll(oldDetails, " ", ""), ",")
	news := strings.Split(strings.ReplaceAll(newDetails, " ", ""), ",")
	for _, o := range olds {
		key := detailsKey(o)
		for _, n := range news {
			if detailsKey(n) == key {
				if o != n && key != o {
					return true
				}
				break
			}
		}
	}
	return false
}

// detailsKey is the "NAME:" prefix of a details entry, up to and including
// the first ':', or the whole entry when it has none (string::substr with
// npos+1 == 0 takes nothing, tqslconvert.cpp:1918-1919).
func detailsKey(e string) string {
	if i := strings.IndexByte(e, ':'); i >= 0 {
		return e[:i+1]
	}
	return ""
}

// usableCred is a credential that survived get_certlist's exclusions, or
// one left out only as expired, kept so a failed match can say so.
type usableCred struct {
	cred    Credential
	expired bool
}

// usableCreds returns creds without those a credential's certificate
// supersedes, and marks those expired on today, the UTC date:
// get_certlist's exclusions (openssl_cert.cpp:853-906, 991-1075,
// 3835-3851). Expired credentials never sign. Every credential must already
// have passed checkCredential, so its Cert and Cert.X509 are set.
func usableCreds(creds []Credential, today Date) []usableCred {
	var out []usableCred
	for _, c := range creds {
		if supersededBy(c.Cert, creds) {
			continue
		}
		out = append(out, usableCred{cred: c, expired: DateOf(c.Cert.X509.NotAfter).Compare(today) < 0})
	}
	return out
}

// supersededBy is tqsl_isCertificateSuperceded (openssl_cert.cpp:991-1075)
// over the certificates in creds, which take the place of TrustedQSL's user
// certificate store. Each Supersedes.Raw, cut at a NUL as a C string is, is
// tried as written and with its first "/Email" changed to "/emailAddress"
// (1037-1053), since ARRL writes the former and OpenSSL the latter. c is
// superseded when one of them equals onelineName of c's issuer, ";", and
// c's serial in decimal (1057-1068). An issuer that prints as "", such as
// an empty name, is compared as "", as in TrustedQSL. c itself is in the
// store, so a value naming its own certificate counts. TrustedQSL first
// consults a status cache that the service fills (1017-1023); go-gabbi has
// none.
//
// TrustedQSL prints the serial from ASN1_INTEGER_get with %ld (1826,
// 1064-1066) and ignores that call's -1 error result, so a serial outside
// a C long is compared as "-1". go-gabbi compares the full serial instead.
func supersededBy(c *Certificate, creds []Credential) bool {
	if c.X509.SerialNumber == nil {
		return false
	}
	want := onelineName(c.X509.RawIssuer) + ";" + c.X509.SerialNumber.String()
	for _, o := range creds {
		if o.Cert == nil || o.Cert.Supersedes == nil {
			continue
		}
		v := o.Cert.Supersedes.Raw
		if i := strings.IndexByte(v, 0); i >= 0 {
			v = v[:i]
		}
		if v == want || strings.Replace(v, "/Email", "/emailAddress", 1) == want {
			return true
		}
	}
	return false
}

// pick is find_matching_cert (tqslconvert.cpp:571-599) over the usable
// credentials, with the errors of tqslconvert.cpp:1539-1561.
func (s *signer) pick(d Date) (Credential, error) {
	anyFound, expired := false, false
	for _, u := range s.creds {
		c := u.cred.Cert
		if !strings.EqualFold(s.st.Call, c.Callsign) || c.DXCC != s.st.DXCC {
			continue
		}
		if u.expired {
			expired = true
			continue
		}
		anyFound = true
		if c.QSONotBefore.IsZero() || c.QSONotAfter.IsZero() ||
			d.Compare(c.QSONotBefore) < 0 || d.Compare(c.QSONotAfter) > 0 {
			continue
		}
		return u.cred, nil
	}
	if anyFound {
		return Credential{}, &QSOError{Field: "QSO_DATE", Err: ErrDateRange,
			Detail: fmt.Sprintf("no certificate for %s, DXCC entity %d, covers the QSO date %s", s.st.Call, s.st.DXCC, d)}
	}
	err := ErrCertMismatch
	detail := fmt.Sprintf("no certificate for %s, DXCC entity %d", s.st.Call, s.st.DXCC)
	if expired {
		return Credential{}, &QSOError{Field: "CALL", Err: fmt.Errorf("%w: %w", err, ErrExpired), Detail: detail + " that has not expired"}
	}
	return Credential{}, &QSOError{Field: "CALL", Err: err, Detail: detail}
}

// onelineName formats a DER-encoded X.509 name as OpenSSL's
// X509_NAME_oneline does into the 256-byte buffer TrustedQSL passes it for
// the superseded check (openssl_cert.cpp:1000, 1057) and for a signed
// request's issuer (700, 709, 1882). Each attribute is written as "/SN=value",
// or "+SN=value" when it shares an RDN with the one before. SN is the short
// name from [shortName], or the dotted OID cut to 79 characters. In the value,
// '/' and '+' get a backslash and each byte outside ' ' to '~' is written as
// \xHH; the bytes are those OpenSSL holds for the value (see nameEntryData),
// so a BMPString shows its two-byte units. Output stops before the first
// attribute that would take it past 255 characters: that limit is the
// 256-byte buffer TrustedQSL passes, less the NUL, and OpenSSL stops there.
//
// A name OpenSSL cannot decode, including one over 1 MiB, gives "", as does
// an empty one. In these cases onelineName differs from OpenSSL. A name that
// is not DER gives "", where OpenSSL reads BER lengths. A name with an OID
// arc above 2^31-1 gives "", because encoding/asn1 rejects the OID, where
// OpenSSL prints the arc. Go's x509 parser rejects both kinds of name, so no
// parsed certificate holds one. An attribute type OpenSSL names but
// shortName does not is written as its dotted OID.
// testdata/oneline/openssl.txt records OpenSSL's output for each case.
func onelineName(der []byte) string {
	ents, ok := parseNameEntries(der)
	if !ok {
		return ""
	}
	const maxLen = 255
	var b []byte
	prevSet := -1
	for _, e := range ents {
		sep := byte('/')
		if e.set == prevSet {
			sep = '+'
		}
		sn := shortName(e.oid.String())
		if sn == "" {
			// i2t_ASN1_OBJECT into an 80-byte buffer (x509_obj.c).
			sn = e.oid.String()
			if len(sn) > 79 {
				sn = sn[:79]
			}
		}
		ent := append([]byte{sep}, sn...)
		ent = append(ent, '=')
		for _, c := range e.data {
			switch {
			case c < ' ' || c > '~':
				ent = fmt.Appendf(ent, `\x%02X`, c)
			case c == '/' || c == '+':
				ent = append(ent, '\\', c)
			default:
				ent = append(ent, c)
			}
		}
		if len(b)+len(ent) > maxLen {
			break
		}
		b = append(b, ent...)
		prevSet = e.set
	}
	return string(b)
}

// nameEntry is one attribute of an X.509 name.
type nameEntry struct {
	oid asn1.ObjectIdentifier
	// set numbers the RDN the attribute belongs to.
	set int
	// data is the value as OpenSSL's ASN1_STRING holds it.
	data []byte
}

// parseNameEntries reads a DER-encoded name into its attributes, in order.
// It fails where d2i_X509_NAME fails, for the DER forms
// testdata/oneline/openssl.txt covers and for a name over 1 MiB, and also on
// any input that is not DER or holds an OID arc that does not fit int32.
func parseNameEntries(der []byte) ([]nameEntry, bool) {
	// x509_name_ex_d2i reads at most X509_NAME_MAX, 1 MiB (x_name.c).
	if len(der) > 1<<20 {
		return nil, false
	}
	var name asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &name); err != nil || len(rest) != 0 ||
		name.Class != asn1.ClassUniversal || name.Tag != asn1.TagSequence || !name.IsCompound {
		return nil, false
	}
	var ents []nameEntry
	for set, rdns := 0, name.Bytes; len(rdns) > 0; set++ {
		var rdn asn1.RawValue
		var err error
		if rdns, err = asn1.Unmarshal(rdns, &rdn); err != nil ||
			rdn.Class != asn1.ClassUniversal || rdn.Tag != asn1.TagSet || !rdn.IsCompound {
			return nil, false
		}
		for atvs := rdn.Bytes; len(atvs) > 0; {
			var atv asn1.RawValue
			if atvs, err = asn1.Unmarshal(atvs, &atv); err != nil ||
				atv.Class != asn1.ClassUniversal || atv.Tag != asn1.TagSequence || !atv.IsCompound {
				return nil, false
			}
			var e nameEntry
			var v asn1.RawValue
			rest, err := asn1.Unmarshal(atv.Bytes, &e.oid)
			if err == nil {
				rest, err = asn1.Unmarshal(rest, &v)
			}
			if err != nil || len(rest) != 0 {
				return nil, false
			}
			var ok bool
			if e.data, ok = nameEntryData(v); !ok {
				return nil, false
			}
			e.set = set
			ents = append(ents, e)
		}
	}
	return ents, true
}

// nameEntryData returns the bytes OpenSSL 3.6.5 keeps for an attribute
// value, or false when d2i_X509_NAME rejects the value. The rules are those
// testdata/oneline/openssl.txt shows. Only universal tags are accepted. A
// SEQUENCE keeps its whole encoding. Any other constructed value is read as
// the contents of its pieces joined (collectString), and the rules for its
// tag then apply to the result. A BIT STRING drops its unused-bits byte and
// clears those bits. UTF8String, BMPString and UniversalString must hold
// valid code points. The other accepted types keep their contents as they
// are.
func nameEntryData(v asn1.RawValue) ([]byte, bool) {
	if v.Class != asn1.ClassUniversal {
		return nil, false
	}
	c := v.Bytes
	if v.IsCompound {
		if v.Tag == asn1.TagSequence {
			return v.FullBytes, true
		}
		var ok bool
		if c, ok = collectString(nil, c, 0); !ok {
			return nil, false
		}
	}
	switch v.Tag {
	case asn1.TagBitString:
		if len(c) == 0 || c[0] > 7 {
			return nil, false
		}
		d := bytes.Clone(c[1:])
		if len(d) > 0 {
			d[len(d)-1] &= 0xFF << c[0]
		}
		return d, true
	case 7, 8, 9, 11, 13, 14, 15, 29, asn1.TagNumericString, asn1.TagPrintableString,
		asn1.TagT61String, asn1.TagIA5String:
		return c, true
	case asn1.TagUTF8String:
		return c, utf8.Valid(c)
	case asn1.TagBMPString:
		if len(c)%2 != 0 {
			return nil, false
		}
		for i := 0; i < len(c); i += 2 {
			if r := rune(c[i])<<8 | rune(c[i+1]); utf16.IsSurrogate(r) {
				return nil, false
			}
		}
		return c, true
	case 28: // UniversalString
		if len(c)%4 != 0 {
			return nil, false
		}
		for i := 0; i < len(c); i += 4 {
			r := binary.BigEndian.Uint32(c[i:])
			if r > unicode.MaxRune || utf16.IsSurrogate(rune(r)) {
				return nil, false
			}
		}
		return c, true
	}
	return nil, false
}

// collectString appends to b the contents of the primitive pieces of a
// constructed string, whatever their tags, descending into constructed
// pieces up to five levels below the value. An end-of-contents marker is an
// error, since DER has no indefinite lengths. This is what
// testdata/oneline/openssl.txt shows OpenSSL doing.
func collectString(b, pieces []byte, depth int) ([]byte, bool) {
	for len(pieces) > 0 {
		if len(pieces) >= 2 && pieces[0] == 0 && pieces[1] == 0 {
			return nil, false
		}
		var p asn1.RawValue
		var err error
		if pieces, err = asn1.Unmarshal(pieces, &p); err != nil {
			return nil, false
		}
		if !p.IsCompound {
			b = append(b, p.Bytes...)
			continue
		}
		var ok bool
		if depth >= 5 {
			return nil, false
		}
		if b, ok = collectString(b, p.Bytes, depth+1); !ok {
			return nil, false
		}
	}
	return b, true
}

// shortName returns OpenSSL's short name (obj_dat.h) for the attribute
// types found in certificate names, plus AROcallsign, which TrustedQSL
// registers (tqsllib.cpp:64-96), or "" for any other type.
func shortName(oid string) string {
	switch oid {
	case "2.5.4.3":
		return "CN"
	case "2.5.4.4":
		return "SN"
	case "2.5.4.5":
		return "serialNumber"
	case "2.5.4.6":
		return "C"
	case "2.5.4.7":
		return "L"
	case "2.5.4.8":
		return "ST"
	case "2.5.4.9":
		return "street"
	case "2.5.4.10":
		return "O"
	case "2.5.4.11":
		return "OU"
	case "2.5.4.12":
		return "title"
	case "2.5.4.17":
		return "postalCode"
	case "2.5.4.42":
		return "GN"
	case "2.5.4.43":
		return "initials"
	case "2.5.4.46":
		return "dnQualifier"
	case "0.9.2342.19200300.100.1.1":
		return "UID"
	case "0.9.2342.19200300.100.1.25":
		return "DC"
	case "1.2.840.113549.1.9.1":
		return "emailAddress"
	case oidCallsign:
		return "AROcallsign"
	}
	return ""
}
