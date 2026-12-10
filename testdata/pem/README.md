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
compares. The fourteen rows where go-gabbi differs from OpenSSL are listed in
`pemDifferences` with their reasons: one that depends on whether `char` is
signed, four with bytes after the certificate, four with a line that starts
with `-` after the data, two with a UTF-8 byte order mark, and three with a
non-certificate block whose header has a line without a colon.

OpenSSL reads a line in pieces of at most 254 bytes. The rows after "300
spaces after BEGIN" put runs of spaces, long lines, colons, a header, CRLF and
the BEGIN and END lines at or next to a piece boundary, to pin what the cut
does: a piece of only spaces is a blank line, unless the piece before it ended
without a newline. That holds within the block; the pieces of the BEGIN line
itself do not count. The rows after "BEGIN after 254 bytes on its line" cover
bytes after the certificate, `-` lines after the data, a byte order mark,
control bytes at the end of a line, text after END, a colon in a later piece
of a header line, a block with no END line, and headers with a line without a
colon.

Regenerate with the command in the comment at the top of `pem.c`. It runs in
the TrustedQSL 2.8.8 image, which has the OpenSSL headers. Build the program
outside the repository and do not commit it.
