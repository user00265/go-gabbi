# TrustedQSL .tq8 (GAbbI) fixtures

`testdata/tq8/VERSION/` holds what TrustedQSL's ADIF converter
(`tqsl_getConverterGABBI`) returns for each case in `cases/`, for TrustedQSL
2.8.7 (Debian `trustedqsl` 2.8.7-1) and 2.8.8 (built from ARRL's source
tarball). The images are described in `testdata/tqsl/Containerfile.VERSION`.

## Regenerating

```sh
just fixtures 2.8.7    # or: sh testdata/tq8/generate.sh 2.8.7
just fixtures 2.8.8
```

`testdata/tqsl/image.sh VERSION` builds `localhost/go-gabbi-tqsl:VERSION`
if it is missing; only that build uses the network. The harness runs with
`--network=none`, a fresh `TQSLDIR` per case, a disposable CA, and fresh
RSA-1024 keys. Keys, the CA and `.p12` files never leave the container. Keys,
timestamps and signatures change on every run. Review regenerated output
before keeping it, and never edit a fixture to make a test pass.

## Case files

`cases/NAME.case` has one directive per line. A line whose first non-blank
character is `#` is a comment. Trailing whitespace is ignored.

```
cert CALL DXCC NOTBEFORE NOTAFTER SERIAL   one or more; dates are YYYY-MM-DD
station FIELD VALUE                        GAbbI field id; the value runs to end of line
modemap ADIFMODE GABBIMODE                 zero or more, applied in order
filter FROM TO                             YYYY-MM-DD, or - for an open end
seed KEY<TAB>VALUE                         row put in the duplicate database before run 1
run ADIFFILE allowdupes=0|1 commit=0|1     one or more; each is one converter pass
```

Each `cert` line becomes a certificate from the test CA with the given QSO
date range, DXCC entity and serial (a positive decimal number), imported as
`certN.p12`. TrustedQSL selects the certificates whose callsign and DXCC
match the station; the harness stops if it selects a different number than
the case declares for that callsign and entity. `station CALL`
and `station DXCC` are required and go to `tqsl_setLocationCallSign`. The
other station fields are set page by page with `tqsl_setLocationField`, each
followed by `tqsl_updateStationLocationCapture`. `GRIDSQUARE` is split on
commas and each token goes through `tqsl_verifyGridFormat` first, as the
station editor does (`tqslwiz.cpp:1038-1141`). A grid that fails that check,
or a field that is on no location page for the entity, stops the harness.

Before run 1 the harness probes the duplicate database the way TQSL does at
startup (`tqsl.cpp:6390-6397`), so the database exists and no run sees
`TQSL_NEW_UPLOAD_DB`. Seed rows are then written with
`tqsl_putDuplicateRecord` and committed. ADIF files named by `run` are read
from `cases/`. `cases/selftest/` holds hand-written files for the reader
tests in `fixture_test.go`; the harness does not run them.

## Cases

| Case | What it covers |
|---|---|
| `normal`, `chained`, `switch`, `switch-chained`, `dupe-preamble` | One certificate, a chained mode map, two certificates, and a duplicate before a certificate switch. |
| `bands` | FREQ-only records, odd frequencies and the receive side. |
| `modes` | Mode and submode mapping. |
| `sat` | Satellite and EME propagation modes. |
| `calls` | Call sign shapes. |
| `first-freq`, `first-baddate`, `first-nocall` | The first record or records have no BAND. |
| `junk` | Invalid records between valid ones. |
| `freq-nonband` | A FREQ that reads as zero and no BAND, or a blank BAND and FREQ, after a valid record (run 1) and as the first record (run 2). |
| `daterange`, `daterange-filter` | Certificate date ranges, and a date filter that drops one QSO. TrustedQSL applies the filter before the certificate check, so the filter has its own case. |
| `station-ca`, `station-ja`, `station-fi`, `station-us-park`, `station-us-nostate`, `station-zones-none`, `station-grid-list`, `station-grid-lower` | Station records for other entities and for missing or unusual fields. |
| `dupe-same`, `dupe-changed`, `dupe-gained`, `dupe-lost`, `dupe-legacy`, `dupe-legacy-current`, `restart` | The duplicate database. |
| `dupe-gained-seed` | Helper. Its run 1 `.db` holds the row that `dupe-gained` seeds. |
| `deferred-station` | A mode map whose second step fails, with two certificates. |

The seed lines of the `dupe-*` and `restart` cases are copied from the `.db`
files of `dupe-same` and `dupe-gained-seed`. A legacy key is the `SIGNDATA` of
the QSO followed by the certificate serial in uppercase hex (12345 is `3039`).
TrustedQSL never reads the value of a legacy row, so the case files give it a
placeholder.

## Golden tests

`TestSignTrustedQSLGolden` runs every case for every version in
`fixtureVersions()`. A case whose events hold an error other than 23 and 37 is
skipped, with the codes in the skip message. It must be in `tq8PolicyCases` or
in `tq8OwnTestCases` with the test that runs it, and the golden test fails if
it is in neither. `TestSignPolicyMatchesTrustedQSL` compares each QSO's outcome
and, for a QSO TrustedQSL rejected with its custom error, the error text,
except the QSOs in `tq8MessageDifferences`. For a case without such errors, the
golden test signs each run with `Compliant`, then compares the records, the
report and the duplicate store with the run's `.gabbi`, `.events` and `.db`.
`tq8KnownGaps` lists the cases that do not pass yet, each with the reason it
fails.

`TestFixtureVersionsAgree` checks that 2.8.7 and 2.8.8 gave the same results.
Events and databases must match byte for byte. Records must match once the
version strings are masked and the certificate and signature values are left
out.

## Output

For run N (from 1) of case NAME:

- `NAME.N.gabbi`: every record the converter returns, written unchanged.
- `NAME.N.events`: one line per converter call. `REC TYPE` for a record,
  where TYPE is `IDENT`, `tCERT`, `tSTATION` or `tCONTACT`, or
  `ERR CODE<TAB>MESSAGE<TAB>CUSTOM` for a NULL return with an error, where
  MESSAGE is `tqsl_getErrorString()` and CUSTOM is `tQSL_CustomError` as it
  was before that call. On `ERR 23` (`TQSL_SIGNINIT_ERROR`) the harness calls
  `tqsl_beginSigning` and continues; it continues past every other error too.
- `NAME.N.db`: the duplicate database after the run's commit or rollback, one
  `KEY<TAB>VALUE` row per line, sorted by key in byte order.

In `.events` and `.db` fields, a backslash, newline, carriage return or tab
is written as `\\`, `\n`, `\r` or `\t`.

## Same-key interop verification

`just interop VERSION` (or `sh testdata/tq8/verify-interop.sh VERSION`) runs
an offline same-key check between go-gabbi and TrustedQSL VERSION with
disposable keys in a temporary directory. It checks `.p12` import with empty
and non-empty passwords, `.tq6` certificate store restoration,
superseded-certificate exclusion, `MFSK`/`FT4` submode mapping, and
byte-for-byte `SIGNDATA` and `SIGN_LOTW_V2.0` parity. It also has TrustedQSL
export `cert2.p12` with an empty password to `tqsl-export.p12` in the work
directory, and `TestInteropVerify` checks that `LoadPKCS12` reads that file to
the same certificate, key and CA certificates as `cert2.p12`.
