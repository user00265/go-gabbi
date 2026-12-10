# PEM_read_bio_X509 oracle

`pem.c` builds texts from `../ca/0a.der`, a public ARRL CA certificate,
written as 64-character base64 lines with one change in each: PEM headers,
blank lines, line lengths, line ends, text around the block, and
non-certificate blocks before the certificate. It runs OpenSSL's
`PEM_read_bio_X509` on each, the call TrustedQSL makes on every certificate
element of a `.tq6` file. `openssl.txt` is that output: a `#` line with each
text's label, then the text in hex, a tab, `OK` or `FAIL`, a tab, and
OpenSSL's reason. Its first line names the OpenSSL version.

`TestFirstPEMCertMatchesOpenSSL` (`tq6_test.go`) feeds each text to
`firstPEMCert`, and to `ParseTQ6` when XML can carry it unchanged, and
compares. The two rows where go-gabbi differs from OpenSSL are listed in
`pemDifferences` with their reasons.

Regenerate with the command in the comment at the top of `pem.c`. It runs in
the TrustedQSL 2.8.8 image, which has the OpenSSL headers. Build the program
outside the repository and do not commit it.
