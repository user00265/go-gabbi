# CSR subject oracle

`csrname.c` calls OpenSSL's `X509_NAME_add_entry_by_NID` the way
`tqsl_createCertRequest` does for the three entries of a request's subject:
`MBSTRING_ASC`, length -1, one entry added to an empty name. It registers the
`AROcallsign` object first, as `tqsl_init` does. TrustedQSL ignores the return
value of each call, so a value OpenSSL refuses is silently left out of the
subject. `openssl.txt` is the output: a `#` line with each case's label, then
the entry kind, the value in hex and the DER of the name, separated by tabs, or
`failed` when OpenSSL refuses the value. Its first line names the OpenSSL
version.

What the output shows:

- commonName takes at most 64 bytes and an empty one fails. TrustedQSL's name
  buffer holds 60.
- emailAddress takes at most 128 bytes, fails on a byte above 0x7F and on an
  empty value. TrustedQSL's email buffer holds 180, so an email of 129 to 180
  bytes is dropped from the subject.
- AROcallsign has no length limit, and an empty value passes.
- A byte above 0x7F in a commonName or AROcallsign is read as a Latin-1
  character, so UTF-8 text is encoded a second time. `José Ñandú` becomes 19
  bytes.

`TestBuildRequestSubjectMatchesOpenSSL` (`request_test.go`) builds a request
with each value and compares its subject entry with the row. A value OpenSSL
refuses must give an error from `BuildRequest`. The rows where `BuildRequest`
differs for another reason are listed by label in `csrNameDifferences`.
`TestBuildRequestNonASCIISubject` checks the double encoding against the
TrustedQSL fixtures.

Regenerate with the command in the comment at the top of `csrname.c`. It runs
in the TrustedQSL 2.8.8 image, which has the OpenSSL headers. Build the program
outside the repository and do not commit it.
