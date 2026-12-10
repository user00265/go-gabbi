/*
 * Prints every object identifier to which OpenSSL gives a short name, as
 * X509_NAME_oneline would print it for an attribute of that type: the dotted
 * OID, a tab, and the short name, one line per distinct OID, sorted bytewise.
 * X509_NAME_oneline uses OBJ_obj2nid and OBJ_nid2sn for any object OpenSSL
 * knows, attribute type or not (crypto/x509/x509_obj.c), and prints the
 * dotted form only for an OID without a short name. Each OID here is resolved
 * the way a decoded name resolves it: from its dotted text with
 * OBJ_txt2obj(text, 1), then OBJ_obj2nid, then OBJ_nid2sn. Asking an object
 * for its own NID would not show which name a decoded name gets when two
 * objects share an OID. TrustedQSL's own objects are registered first with
 * OBJ_create, as tqsl_init does (tqsllib.cpp:80-95, 357-363). The output is
 * committed as objects.txt and is the source of shortnames.go (see
 * mkshortnames.py). A summary of what was left out goes to stderr.
 *
 * Regenerate in the TrustedQSL 2.8.8 image, which has the OpenSSL headers
 * (header line first, then the program's output):
 *   podman run --rm --network=none -v "$PWD":/w:Z -w /w \
 *     "$(sh ../tqsl/image.sh 2.8.8)" sh -c \
 *     'gcc -O0 -o /tmp/objects objects.c -lcrypto &&
 *      { echo "# $(openssl version), $(gcc --version | head -1)";
 *        /tmp/objects; } > objects.txt'
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/asn1.h>
#include <openssl/objects.h>

#define TQSL_OID_BASE "1.3.6.1.4.1.12348.1."

/* tqsllib.cpp:80-95 */
static const char *custom_objects[][3] = {
	{ TQSL_OID_BASE "1", "AROcallsign", "AROcallsign" },
	{ TQSL_OID_BASE "2", "QSONotBeforeDate", "QSONotBeforeDate" },
	{ TQSL_OID_BASE "3", "QSONotAfterDate", "QSONotAfterDate" },
	{ TQSL_OID_BASE "4", "dxccEntity", "dxccEntity" },
	{ TQSL_OID_BASE "5", "supercededCertificate", "supercededCertificate" },
	{ TQSL_OID_BASE "6", "tqslCRQIssuerOrganization", "tqslCRQIssuerOrganization" },
	{ TQSL_OID_BASE "7", "tqslCRQIssuerOrganizationalUnit", "tqslCRQIssuerOrganizationalUnit" },
	{ TQSL_OID_BASE "8", "tqslCRQEmail", "tqslCRQEmail" },
	{ TQSL_OID_BASE "9", "tqslCRQAddress1", "tqslCRQAddress1" },
	{ TQSL_OID_BASE "10", "tqslCRQAddress2", "tqslCRQAddress2" },
	{ TQSL_OID_BASE "11", "tqslCRQCity", "tqslCRQCity" },
	{ TQSL_OID_BASE "12", "tqslCRQState", "tqslCRQState" },
	{ TQSL_OID_BASE "13", "tqslCRQPostal", "tqslCRQPostal" },
	{ TQSL_OID_BASE "14", "tqslCRQCountry", "tqslCRQCountry" },
};

static int cmp(const void *a, const void *b) {
	return strcmp(*(char *const *)a, *(char *const *)b);
}

int main(void) {
	for (size_t i = 0; i < sizeof custom_objects / sizeof custom_objects[0]; i++)
		if (OBJ_create(custom_objects[i][0], custom_objects[i][1], custom_objects[i][2]) == 0)
			return 1;
	enum { MAXLINES = 8192 };
	static char *lines[MAXLINES];
	int n = 0, noshort = 0, nooid = 0, objects = 0;
	for (int nid = 1; nid < 100000; nid++) {
		ASN1_OBJECT *obj = OBJ_nid2obj(nid);
		if (obj == NULL)
			continue;
		objects++;
		char text[256];
		if (OBJ_obj2txt(text, sizeof text, obj, 1) <= 0) {
			nooid++;
			continue;
		}
		ASN1_OBJECT *back = OBJ_txt2obj(text, 1);
		const char *sn = back == NULL ? NULL : OBJ_nid2sn(OBJ_obj2nid(back));
		ASN1_OBJECT_free(back);
		if (sn == NULL) {
			noshort++;
			fprintf(stderr, "no short name: nid %d %s\n", nid, text);
			continue;
		}
		if (n == MAXLINES)
			return 1;
		char *line = malloc(strlen(text) + strlen(sn) + 2);
		sprintf(line, "%s\t%s", text, sn);
		lines[n++] = line;
	}
	qsort(lines, n, sizeof lines[0], cmp);
	int out = 0;
	for (int i = 0; i < n; i++) {
		if (i > 0 && strcmp(lines[i], lines[i - 1]) == 0)
			continue;
		puts(lines[i]);
		out++;
	}
	fprintf(stderr, "objects %d, without an OID %d, without a short name %d, lines %d\n",
		objects, nooid, noshort, out);
	return 0;
}
