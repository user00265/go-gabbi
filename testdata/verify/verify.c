/*
 * Prints whether OpenSSL's X509_verify_cert accepts each chain below when it
 * is set up the way TrustedQSL's tqsl_ssl_verify_cert sets it up
 * (openssl_cert.cpp:4014-4082): the leaf, no intermediates, the root as the
 * trusted stack, purpose 0, X509_V_FLAG_CB_ISSUER_CHECK, and a verify
 * callback that accepts what tqsl_expired_is_ok accepts
 * (openssl_cert.cpp:4335-4341): the errors X509_V_ERR_CERT_HAS_EXPIRED and
 * X509_V_ERR_CERT_UNTRUSTED, at any depth. TrustedQSL uses that callback when
 * it imports a CA or user certificate and when it exports a .p12. The
 * verification time is fixed for each case. The certificates are the public
 * ARRL CA certificates in ../ca/, each Production CA taken as the leaf.
 *
 * Each output line is the leaf file, the root file, the time (UTC), "OK" or
 * "FAIL", and OpenSSL's error string, separated by tabs. The output is
 * committed as openssl.txt and read by TestVerifyChainMatchesTrustedQSL.
 *
 * Regenerate in the TrustedQSL 2.8.8 image, which has the OpenSSL headers
 * (header line first, then the program's output):
 *   podman run --rm --network=none -v "$PWD/..":/w:Z -w /w/verify \
 *     "$(sh ../tqsl/image.sh 2.8.8)" sh -c \
 *     'gcc -O0 -o /tmp/verify verify.c -lcrypto &&
 *      { echo "# $(openssl version), $(gcc --version | head -1)"; /tmp/verify; } > openssl.txt'
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#define CA2023 "0a"
#define ROOT2023 "b6dc0911164d9c51"
#define CA2019 "577d40a73374699002690b7b146076e8cbb9b789"
#define ROOT2015 "83ff0d4bede0cb43"

static const char *cases[][3] = {
	{ CA2023, ROOT2023, "2023-06-29T15:00:18Z" },
	{ CA2023, ROOT2023, "2023-06-29T15:00:19Z" },
	{ CA2023, ROOT2023, "2026-12-09T00:00:00Z" },
	{ CA2023, ROOT2023, "2027-06-29T15:00:19Z" },
	{ CA2023, ROOT2023, "2027-06-29T15:00:20Z" },
	{ CA2023, ROOT2023, "2027-07-01T00:00:00Z" },
	{ CA2023, ROOT2023, "2033-06-25T12:28:35Z" },
	{ CA2023, ROOT2023, "2033-06-25T12:28:36Z" },
	{ CA2023, ROOT2023, "2034-01-01T00:00:00Z" },
	{ CA2019, ROOT2015, "2019-06-19T14:17:57Z" },
	{ CA2019, ROOT2015, "2019-06-19T14:17:58Z" },
	{ CA2019, ROOT2015, "2022-01-01T00:00:00Z" },
	{ CA2019, ROOT2015, "2023-06-19T14:17:59Z" },
	{ CA2019, ROOT2015, "2025-06-06T15:34:29Z" },
	{ CA2019, ROOT2015, "2026-12-09T00:00:00Z" },
	{ CA2023, ROOT2015, "2026-12-09T00:00:00Z" },
	{ CA2019, ROOT2023, "2026-12-09T00:00:00Z" },
	{ CA2019, ROOT2023, "2022-01-01T00:00:00Z" },
};

/* Accepts the two errors tqsl_expired_is_ok accepts and nothing else. */
static int expired_ok(int ok, X509_STORE_CTX *ctx) {
	int e = X509_STORE_CTX_get_error(ctx);
	if (e == X509_V_ERR_CERT_HAS_EXPIRED || e == X509_V_ERR_CERT_UNTRUSTED)
		return 1;
	return ok;
}

static X509 *read_ca(const char *name) {
	char path[128];
	snprintf(path, sizeof path, "../ca/%s.der", name);
	FILE *f = fopen(path, "rb");
	if (f == NULL)
		return NULL;
	X509 *x = d2i_X509_fp(f, NULL);
	fclose(f);
	return x;
}

int main(void) {
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		X509 *leaf = read_ca(cases[i][0]), *root = read_ca(cases[i][1]);
		struct tm tm;
		memset(&tm, 0, sizeof tm);
		if (leaf == NULL || root == NULL || strptime(cases[i][2], "%Y-%m-%dT%H:%M:%SZ", &tm) == NULL)
			return 1;
		STACK_OF(X509) *roots = sk_X509_new_null();
		sk_X509_push(roots, root);
		X509_STORE *store = X509_STORE_new();
		X509_STORE_set_verify_cb(store, expired_ok);
		X509_STORE_CTX *ctx = X509_STORE_CTX_new();
		X509_STORE_CTX_init(ctx, store, leaf, NULL);
		X509_STORE_CTX_set_verify_cb(ctx, expired_ok);
		X509_STORE_CTX_trusted_stack(ctx, roots);
		X509_STORE_CTX_set_purpose(ctx, 0);
		X509_STORE_CTX_set_flags(ctx, X509_V_FLAG_CB_ISSUER_CHECK);
		X509_STORE_CTX_set_time(ctx, 0, timegm(&tm));
		int r = X509_verify_cert(ctx);
		printf("%s\t%s\t%s\t%s\t%s\n", cases[i][0], cases[i][1], cases[i][2], r == 1 ? "OK" : "FAIL",
			X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx)));
		X509_STORE_CTX_free(ctx);
		X509_STORE_free(store);
		sk_X509_pop_free(roots, X509_free);
		X509_free(leaf);
	}
	return 0;
}
