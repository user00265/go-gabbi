/*
 * Prints what OpenSSL's X509_NAME_add_entry_by_NID does with each value
 * below, called the way tqsl_createCertRequest calls it for the three entries
 * of a request's subject: MBSTRING_ASC, length -1, appended, and a return
 * value nobody checks (openssl_cert.cpp:669-677). The AROcallsign object is
 * registered with OBJ_create first, as tqsl_init does (tqsllib.cpp:80-95,
 * 357-363). Each value is added alone to an empty name. For each value the
 * output is a "#" line with its label, then the entry kind, the value in
 * hex, and the DER of the name (i2d_X509_NAME), separated by tabs, or
 * "failed" when the call returns 0. The output is committed as openssl.txt
 * and read by TestBuildRequestSubjectMatchesOpenSSL.
 *
 * Regenerate in the TrustedQSL 2.8.8 image, which has the OpenSSL headers
 * (header line first, then the program's output):
 *   podman run --rm --network=none -v "$PWD":/w:Z -w /w \
 *     "$(sh ../tqsl/image.sh 2.8.8)" sh -c \
 *     'gcc -O0 -o /tmp/csrname csrname.c -lcrypto &&
 *      { echo "# $(openssl version), $(gcc --version | head -1)"; /tmp/csrname; } > openssl.txt'
 */
#include <stdio.h>
#include <string.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#define A10 "AAAAAAAAAA"
#define A60 A10 A10 A10 A10 A10 A10
#define A100 A10 A10 A10 A10 A10 A10 A10 A10 A10 A10

struct vcase {
	const char *label;
	const char *kind; /* AROcallsign, commonName or emailAddress */
	const char *val;
};

#define B10 "bbbbbbbbbb"

/* An email of n bytes is "a@", a run of a and b, then ".c". */
#define E128 "a@" A100 B10 B10 "bbbb" ".c"
#define E129 "a@" A100 B10 B10 "bbbbb" ".c"
#define E150 "a@" A100 B10 B10 B10 B10 "bbbbbb" ".c"
#define E180 "a@" A100 B10 B10 B10 B10 B10 B10 B10 "bbbbbb" ".c"

static const struct vcase cases[] = {
	{ "callsign KF0TST", "AROcallsign", "KF0TST" },
	{ "callsign lower case", "AROcallsign", "kf0tst" },
	{ "callsign 20 bytes", "AROcallsign", "K1" A10 "AAAAAAAA" },
	{ "callsign 21 bytes", "AROcallsign", "K1" A10 "AAAAAAAAA" },
	{ "callsign 100 bytes", "AROcallsign", "K1" A10 A10 A10 A10 A10 A10 A10 A10 A10 "AAAAAAAA" },
	{ "callsign 300 bytes", "AROcallsign", "K1" A100 A100 A10 A10 A10 A10 A10 A10 A10 A10 A10 "AAAAAAAA" },
	{ "callsign with a slash", "AROcallsign", "KF0TST/P" },
	{ "callsign with UTF-8 e acute", "AROcallsign", "K\xc3\xa9" },
	{ "callsign with a lone 0xe9", "AROcallsign", "K\xe9" },
	{ "callsign empty", "AROcallsign", "" },
	{ "name John Q Public", "commonName", "John Q Public" },
	{ "name Jose Nandu in UTF-8", "commonName", "Jos\xc3\xa9 \xc3\x91" "and\xc3\xba" },
	{ "name 60 bytes", "commonName", A60 },
	{ "name 64 bytes", "commonName", A60 "aaaa" },
	{ "name 65 bytes", "commonName", A60 "aaaaa" },
	{ "name 100 bytes", "commonName", A100 },
	{ "name 30 two-byte characters", "commonName", "\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9" },
	{ "name 33 two-byte characters", "commonName", "\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9\xc3\xa9" },
	{ "name with a lone 0xe9", "commonName", "Jos\xe9" },
	{ "name empty", "commonName", "" },
	{ "email a@b.c", "emailAddress", "a@b.c" },
	{ "email 128 bytes", "emailAddress", E128 },
	{ "email 129 bytes", "emailAddress", E129 },
	{ "email 150 bytes", "emailAddress", E150 },
	{ "email 180 bytes", "emailAddress", E180 },
	{ "email with UTF-8 e acute", "emailAddress", "\xc3\xa9@b.c" },
	{ "email with a lone 0xe9", "emailAddress", "\xe9@b.c" },
	{ "email with a control byte", "emailAddress", "a\x01@b.c" },
	{ "email with a space", "emailAddress", "a b@c.d" },
	{ "email empty", "emailAddress", "" },
};

static void
hex(const unsigned char *p, int n) {
	int i;
	for (i = 0; i < n; i++)
		printf("%02x", p[i]);
}

int
main(void) {
	unsigned i;

	OBJ_create("1.3.6.1.4.1.12348.1.1", "AROcallsign", "AROcallsign");
	for (i = 0; i < sizeof cases / sizeof cases[0]; i++) {
		const struct vcase *c = &cases[i];
		X509_NAME *n = X509_NAME_new();
		int nid = OBJ_txt2nid(c->kind);
		int ok = nid != NID_undef &&
		    X509_NAME_add_entry_by_NID(n, nid, MBSTRING_ASC, (unsigned char *)c->val, -1, -1, 0);

		printf("# %s\n%s\t", c->label, c->kind);
		hex((const unsigned char *)c->val, (int)strlen(c->val));
		printf("\t");
		if (ok) {
			unsigned char *der = NULL;
			int len = i2d_X509_NAME(n, &der);
			hex(der, len);
			OPENSSL_free(der);
		} else {
			printf("failed");
		}
		printf("\n");
		X509_NAME_free(n);
	}
	return 0;
}
