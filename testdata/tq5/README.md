# TrustedQSL .tq5 fixtures

`testdata/tq5/VERSION/` holds the certificate requests that
`tqsl_createCertRequest` builds for each case in `cases/`, for TrustedQSL
2.8.7 and 2.8.8 (images in `testdata/tqsl/`). `signer.pem` is the disposable
test certificate that signed the `renewal` and `additional` requests of that
version. It is not an ARRL certificate, and its private key never leaves the
container.

`new.tq5`, `additional.tq5` and `signer.pem` directly in this directory come
from the earlier harness and stay until the golden tests move to the new
layout.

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
