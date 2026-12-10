# Chain verification oracle

`verify.c` runs OpenSSL's `X509_verify_cert` on the public ARRL CA
certificates in `../ca/`, each Production CA taken as the leaf under a root, at
fixed times. It sets the store up as TrustedQSL's `tqsl_ssl_verify_cert` does
and uses a callback that accepts the same two errors as `tqsl_expired_is_ok`:
an expired certificate at any depth, and `X509_V_ERR_CERT_UNTRUSTED`.
`openssl.txt` is that output, one case per line: leaf, root, time, `OK` or
`FAIL`, and OpenSSL's error string. Its first line names the OpenSSL version.

`TestVerifyChainMatchesTrustedQSL` (`chain_test.go`) runs `VerifyChain` with
both `AllowExpiredCA` and `AllowExpiredLeaf` set on every case and compares.
A bad signature and a chain with an intermediate cannot be built from these
four files, so `TestVerifyChainTrustedQSLParity` covers them with synthetic
chains.

Regenerate with the command in the comment at the top of `verify.c`. It runs
in the TrustedQSL 2.8.8 image, which has the OpenSSL headers. Build the program
outside the repository and do not commit it.
