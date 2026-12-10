# TrustedQSL .tq5 fixtures

`testdata/tq5/VERSION/` holds the certificate requests that
`tqsl_createCertRequest` builds for each case in `cases/`, for TrustedQSL
2.8.7 and 2.8.8 (images in `testdata/tqsl/`). `signer.pem` is the disposable
test certificate that signed the `renewal` and `additional` requests of that
version. It is not an ARRL certificate, and its private key never leaves the
container.

## Regenerating

```sh
just fixtures 2.8.7    # or: sh testdata/tq5/generate.sh 2.8.7
just fixtures 2.8.8
```

Generation runs with `--network=none`, a fresh `TQSLDIR` per case, and a
new test CA and signer per run. CSRs, signatures and keys change on every
run. Review regenerated output before keeping it, and never edit a fixture
to make a test pass.

## Case files

`cases/NAME.case` has one `key value` per line; the value runs to the end of
the line. A line whose first non-blank character is `#` is a comment, and
trailing whitespace is ignored. Every key must appear once:

```
kind new|renewal|additional
callsign, name, email, address1, address2, city, state, postal, country
dxcc
notbefore     YYYY-MM-DD
notafter      YYYY-MM-DD, or - for an open-ended range
```

A key with nothing after it is an empty string. The provider is always
`American Radio Relay League` / `Logbook of the World`. `renewal` and
`additional` import the signer and set `req.signer`; `renewal` also sets
`req.renew`.

## Cases

| Case | What it covers |
|---|---|
| `new`, `additional` | An unsigned request and a signed one. |
| `renewal` | A signed request with the renew flag. The harness cannot mark the signer as expiring, so it is a normal signed request. |
| `open-ended` | `notafter -`: no `TQSL_CRQ_QSO_NOT_AFTER`. |
| `nonascii` | Name `José Ñandú` and city `Doña Ana`, written as UTF-8. |
| `longemail` | A 150-byte email. |
| `maxlen` | Every field at its size limit (name 60, address lines and city 80, postal 20, email 128). |
| `portable` | Callsign `KF0TST/P`, kind `additional`. |
| `name-len-1`, `name-len-2` | Names one and two bytes longer than `new`, so the CSR length takes all three values modulo 3. |

`TestBuildRequestTrustedQSLGolden` builds every case with `BuildRequest` for
every version in `fixtureVersions()` and compares the result with the fixture.
`tq5KnownGaps` lists the cases that do not pass yet, each with the reason it
fails. A fixture's ident reads `TQSL: VERSION, Lib: VVERSION`. The test
passes that program and version, and replaces the library version in its own
output with the fixture's.

`TestFixtureVersionsAgree` checks that the two versions agree. The CSR values
differ between runs because the keys do, so it compares the CSR subject and
signature algorithm and leaves the rest of the value out.
