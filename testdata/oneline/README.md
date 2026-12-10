# X509_NAME_oneline oracle

`oneline.c` builds a list of X.509 names, encodes each as DER, decodes it with
OpenSSL's `d2i_X509_NAME` and prints what `X509_NAME_oneline` gives for it into
a 256-byte buffer, the size TrustedQSL passes. It registers TrustedQSL's object
names first, as `tqsl_init` does, so `AROcallsign` prints by name.
`openssl.txt` is that output: a `#` line with each name's label, then the DER
in hex, a tab, and the oneline text, or `d2i failed` when OpenSSL cannot decode
the name. Its first line names the OpenSSL version.

`TestOnelineNameMatchesOpenSSL` (`sign_test.go`) feeds each DER to
`onelineName` and compares. The rows where `onelineName` differs from OpenSSL
are listed by label in `onelineDifferences`.

## Short names

`X509_NAME_oneline` prints `OBJ_nid2sn` of any object OpenSSL knows, whether or
not it is an attribute type, and the dotted OID otherwise. `objects.c` prints
each OID that has a short name, one `OID<TAB>name` line per distinct OID,
sorted. It resolves each OID from its text, as a decoded name does, and
registers TrustedQSL's objects first. `objects.txt` is that output, with the
OpenSSL version on its first line.

`mkshortnames.py` turns `objects.txt` into `shortnames.go` in the repository
root, which holds `shortName`. `TestShortNameMatchesOpenSSL` checks every
line of `objects.txt` against `shortName`, and that the generated file holds
no case the oracle lacks. Python is not needed to run `go test`; `just
check-shortnames` runs the script with `--check`, which fails when the
committed `shortnames.go` differs from what `objects.txt` gives.

## Regenerating

Regenerate `openssl.txt` and `objects.txt` with the commands in the comments
at the top of `oneline.c` and `objects.c`. They run in the TrustedQSL 2.8.8
image, which has the OpenSSL headers. Build the programs outside the
repository and do not commit them. Both oracle files must come from the same
OpenSSL version, and the tests check the version on their first lines. Then,
from the repository root, run `python3 testdata/oneline/mkshortnames.py`.
