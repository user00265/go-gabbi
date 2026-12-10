# X509_NAME_oneline oracle

`oneline.c` builds a list of X.509 names, encodes each as DER, decodes it with
OpenSSL's `d2i_X509_NAME` and prints what `X509_NAME_oneline` gives for it into
a 256-byte buffer, the size TrustedQSL passes. It registers TrustedQSL's object
names first, as `tqsl_init` does, so `AROcallsign` prints by name.
`openssl.txt` is that output: a `#` line with each name's label, then the DER
in hex, a tab, and the oneline text, or `d2i failed` when OpenSSL cannot decode
the name. Its first line names the OpenSSL version.

`TestOnelineNameMatchesOpenSSL` (`sign_test.go`) feeds each DER to
`onelineName` and compares. The few rows where `onelineName` differs on purpose
are listed by label in `onelineDifferences`.

Regenerate with the command in the comment at the top of `oneline.c`. It runs
in the TrustedQSL 2.8.8 image, which has the OpenSSL headers. Build the program
outside the repository and do not commit it.
