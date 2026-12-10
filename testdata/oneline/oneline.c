/*
 * Prints what OpenSSL's X509_NAME_oneline gives for each name below, called
 * the way TrustedQSL calls it: into a 256-byte buffer (openssl_cert.cpp:1000
 * and 1057 for the superseded check, 700, 709 and 1882 for the issuer of a
 * signed request), after registering TrustedQSL's object names with
 * OBJ_create as tqsl_init does (tqsllib.cpp:80-95, 357-363). Each name is
 * DER-encoded here and decoded with d2i_X509_NAME, as a certificate's issuer
 * is. For each name the output is a "#" line with its label, then the DER in
 * hex, a tab, and the oneline text, or "NULL" when the call returns NULL, or
 * "d2i failed" when OpenSSL cannot decode the DER. The output is committed as
 * openssl.txt and read by TestOnelineNameMatchesOpenSSL.
 *
 * Regenerate in the TrustedQSL 2.8.8 image, which has the OpenSSL headers
 * (header line first, then the program's output):
 *   podman run --rm --network=none -v "$PWD":/w:Z -w /w \
 *     "$(sh ../tqsl/image.sh 2.8.8)" sh -c \
 *     'gcc -O0 -o /tmp/oneline oneline.c -lcrypto &&
 *      { echo "# $(openssl version), $(gcc --version | head -1)"; /tmp/oneline; } > openssl.txt'
 */
#include <stdio.h>
#include <string.h>
#include <openssl/asn1.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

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

/* One attribute. rdn is 1 to start a new RDN, 0 to join the previous one. */
struct ent {
	int rdn;
	const char *oid;
	int tag;
	const char *val;
	int len;
};

#define V(s) s, (int)sizeof(s) - 1
#define PS V_ASN1_PRINTABLESTRING
#define U8 V_ASN1_UTF8STRING
#define IA5 V_ASN1_IA5STRING
#define END { 0, NULL, 0, NULL, 0 }

#define A100 "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define B100 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define C100 "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"

struct ncase {
	const char *label;
	struct ent ents[12];
};

static const struct ncase cases[] = {
	{ "ARRL issuer", {
		{ 1, "2.5.4.6", PS, V("US") },
		{ 1, "2.5.4.8", PS, V("CT") },
		{ 1, "2.5.4.7", PS, V("Newington") },
		{ 1, "2.5.4.10", PS, V("American Radio Relay League") },
		{ 1, "2.5.4.11", PS, V("Logbook of the World") },
		{ 1, "2.5.4.3", PS, V("Logbook of the World Production CA") },
		{ 1, "0.9.2342.19200300.100.1.25", IA5, V("arrl.org") },
		{ 1, "1.2.840.113549.1.9.1", IA5, V("lotw@arrl.org") },
		END } },
	{ "empty name", { END } },
	{ "empty value", { { 1, "2.5.4.3", U8, V("") }, END } },
	{ "slash and plus in a value", { { 1, "2.5.4.3", U8, V("A/B+C") }, END } },
	{ "slash and plus, two attributes in one RDN", {
		{ 1, "2.5.4.3", U8, V("A/B+C") }, { 0, "2.5.4.10", U8, V("X") }, END } },
	{ "two-entry RDN then a new RDN", {
		{ 1, "2.5.4.3", U8, V("A") }, { 0, "2.5.4.10", U8, V("B") },
		{ 1, "2.5.4.11", U8, V("C") }, END } },
	{ "three-entry RDN", {
		{ 1, "2.5.4.3", U8, V("A") }, { 0, "2.5.4.10", U8, V("B") },
		{ 0, "2.5.4.11", U8, V("C") }, END } },
	{ "non-printable bytes", { { 1, "2.5.4.3", U8, V("a\001b\tc\177d") }, END } },
	{ "backslash and equals", { { 1, "2.5.4.3", U8, V("a\\b=c,d;e") }, END } },
	{ "T61String byte above tilde", { { 1, "2.5.4.3", V_ASN1_T61STRING, V("caf\351") }, END } },
	{ "UTF8String non-ASCII", { { 1, "2.5.4.3", U8, V("Zo\303\253 \305\201") }, END } },
	{ "BMPString ASCII", { { 1, "2.5.4.3", V_ASN1_BMPSTRING, V("\000A\000B") }, END } },
	{ "BMPString non-ASCII", { { 1, "2.5.4.3", V_ASN1_BMPSTRING, V("\000\351\001A") }, END } },
	{ "UniversalString", { { 1, "2.5.4.3", V_ASN1_UNIVERSALSTRING, V("\000\000\000A") }, END } },
	{ "GeneralString", { { 1, "2.5.4.3", V_ASN1_GENERALSTRING, V("ABCD") }, END } },
	{ "GeneralString, nonzero only every fourth byte", {
		{ 1, "2.5.4.3", V_ASN1_GENERALSTRING, V("\000\000\000A\000\000\000B") }, END } },
	{ "VisibleString", { { 1, "2.5.4.3", V_ASN1_VISIBLESTRING, V("vis") }, END } },
	{ "NumericString", { { 1, "2.5.4.3", V_ASN1_NUMERICSTRING, V("123 4") }, END } },
	{ "leading and trailing space", { { 1, "2.5.4.3", U8, V(" A ") }, END } },
	{ "attribute with no short name", { { 1, "1.2.3.4", U8, V("x") }, END } },
	{ "AROcallsign, registered by TrustedQSL", { { 1, TQSL_OID_BASE "1", U8, V("KF0TST") }, END } },
	{ "OID arc of 2^31", { { 1, "1.2.2147483648", U8, V("x") }, END } },
	{ "OID longer than 79 characters", {
		{ 1, "1.2.3.4.5.6.7.8.9.10.11.12.13.14.15.16.17.18.19.20.21.22.23.24.25.26.27.28.29.30.31.32", U8, V("x") },
		END } },
	{ "INTEGER 5", { { 1, "2.5.4.3", V_ASN1_INTEGER, V("\005") }, END } },
	{ "INTEGER 0", { { 1, "2.5.4.3", V_ASN1_INTEGER, V("\000") }, END } },
	{ "INTEGER -5", { { 1, "2.5.4.3", V_ASN1_INTEGER, V("\373") }, END } },
	{ "INTEGER 255", { { 1, "2.5.4.3", V_ASN1_INTEGER, V("\000\377") }, END } },
	{ "INTEGER 65", { { 1, "2.5.4.3", V_ASN1_INTEGER, V("A") }, END } },
	{ "OCTET STRING", { { 1, "2.5.4.3", V_ASN1_OCTET_STRING, V("oct") }, END } },
	{ "BOOLEAN", { { 1, "2.5.4.3", V_ASN1_BOOLEAN, V("\377") }, END } },
	{ "OBJECT IDENTIFIER", { { 1, "2.5.4.3", V_ASN1_OBJECT, V("\052\003") }, END } },
	{ "UTCTime", { { 1, "2.5.4.3", V_ASN1_UTCTIME, V("270629150019Z") }, END } },
	{ "BIT STRING", { { 1, "2.5.4.3", V_ASN1_BIT_STRING, V("\000A") }, END } },
	{ "NULL", { { 1, "2.5.4.3", V_ASN1_NULL, V("") }, END } },
	{ "ENUMERATED", { { 1, "2.5.4.3", V_ASN1_ENUMERATED, V("\001") }, END } },
	{ "VideotexString", { { 1, "2.5.4.3", V_ASN1_VIDEOTEXSTRING, V("vt") }, END } },
	{ "GraphicString", { { 1, "2.5.4.3", V_ASN1_GRAPHICSTRING, V("gr") }, END } },
	{ "GeneralizedTime", { { 1, "2.5.4.3", V_ASN1_GENERALIZEDTIME, V("20270629150019Z") }, END } },
	{ "SEQUENCE", { { 1, "2.5.4.3", 0x30, V("\014\001A") }, END } },
	{ "SET", { { 1, "2.5.4.3", 0x31, V("\014\001A") }, END } },
	{ "context-specific [0]", { { 1, "2.5.4.3", 0x80, V("A") }, END } },
	{ "PrintableString with @", { { 1, "2.5.4.3", PS, V("a@b") }, END } },
	{ "IA5String with a byte above 0x7F", { { 1, "2.5.4.3", IA5, V("a\351") }, END } },
	{ "NumericString with a letter", { { 1, "2.5.4.3", V_ASN1_NUMERICSTRING, V("1a") }, END } },
	{ "UTF8String, invalid UTF-8", { { 1, "2.5.4.3", U8, V("a\377") }, END } },
	{ "UTF8String with NUL", { { 1, "2.5.4.3", U8, V("a\000b") }, END } },
	{ "BMPString, odd length", { { 1, "2.5.4.3", V_ASN1_BMPSTRING, V("\000A\000") }, END } },
	{ "BMPString, surrogate", { { 1, "2.5.4.3", V_ASN1_BMPSTRING, V("\330\000") }, END } },
	{ "UniversalString, length 3", { { 1, "2.5.4.3", V_ASN1_UNIVERSALSTRING, V("\000\000A") }, END } },
	{ "UniversalString above U+10FFFF", { { 1, "2.5.4.3", V_ASN1_UNIVERSALSTRING, V("\000\021\000\000") }, END } },
	{ "unknown attribute, invalid UTF-8", { { 1, "1.2.3.4", U8, V("a\377") }, END } },
	{ "unknown attribute with INTEGER", { { 1, "1.2.3.4", V_ASN1_INTEGER, V("\005") }, END } },
	{ "BIT STRING with one unused bit", { { 1, "2.5.4.3", V_ASN1_BIT_STRING, V("\001A") }, END } },
	{ "BIT STRING, empty", { { 1, "2.5.4.3", V_ASN1_BIT_STRING, V("\000") }, END } },
	{ "BIT STRING, 8 unused bits", { { 1, "2.5.4.3", V_ASN1_BIT_STRING, V("\010A") }, END } },
	{ "BIT STRING, no content", { { 1, "2.5.4.3", V_ASN1_BIT_STRING, V("") }, END } },
	{ "BIT STRING, one unused bit and no data", { { 1, "2.5.4.3", V_ASN1_BIT_STRING, V("\001") }, END } },
	{ "BIT STRING with a trailing zero byte", { { 1, "2.5.4.3", V_ASN1_BIT_STRING, V("\000A\000") }, END } },
	{ "BIT STRING, three unused bits in 0xFF", { { 1, "2.5.4.3", V_ASN1_BIT_STRING, V("\003A\377") }, END } },
	{ "constructed UTF8String", { { 1, "2.5.4.3", 0x2c, V("\014\001A\014\001B") }, END } },
	{ "constructed UTF8String holding a PrintableString", { { 1, "2.5.4.3", 0x2c, V("\014\001A\023\001B") }, END } },
	{ "constructed UTF8String holding a constructed UTF8String", { { 1, "2.5.4.3", 0x2c, V("\014\001A\054\003\014\001B") }, END } },
	{ "constructed UTF8String, empty", { { 1, "2.5.4.3", 0x2c, V("") }, END } },
	{ "constructed UTF8String split inside a character", { { 1, "2.5.4.3", 0x2c, V("\014\001\303\014\001\251") }, END } },
	{ "constructed PrintableString", { { 1, "2.5.4.3", 0x33, V("\023\001A\023\001B") }, END } },
	{ "constructed BMPString", { { 1, "2.5.4.3", 0x3e, V("\036\002\000A") }, END } },
	{ "constructed BIT STRING", { { 1, "2.5.4.3", 0x23, V("\003\002\000A") }, END } },
	{ "constructed ObjectDescriptor", { { 1, "2.5.4.3", 0x27, V("\007\001A") }, END } },
	{ "constructed EXTERNAL", { { 1, "2.5.4.3", 0x28, V("\014\001A") }, END } },
	{ "constructed SEQUENCE holding two strings", { { 1, "2.5.4.3", 0x30, V("\014\001A\023\001B") }, END } },
	{ "UTF8String, overlong NUL", { { 1, "2.5.4.3", U8, V("\300\200") }, END } },
	{ "UTF8String, surrogate", { { 1, "2.5.4.3", U8, V("\355\240\200") }, END } },
	{ "UTF8String, above U+10FFFF", { { 1, "2.5.4.3", U8, V("\364\220\200\200") }, END } },
	{ "UTF8String, five-byte form", { { 1, "2.5.4.3", U8, V("\370\210\200\200\200") }, END } },
	{ "UTF8String, U+FFFF", { { 1, "2.5.4.3", U8, V("\357\277\277") }, END } },
	{ "UTF8String, U+10FFFF", { { 1, "2.5.4.3", U8, V("\364\217\277\277") }, END } },
	{ "BMPString, surrogate pair", { { 1, "2.5.4.3", V_ASN1_BMPSTRING, V("\330\075\336\000") }, END } },
	{ "BMPString, U+FFFF", { { 1, "2.5.4.3", V_ASN1_BMPSTRING, V("\377\377") }, END } },
	{ "BMPString, U+FFFE", { { 1, "2.5.4.3", V_ASN1_BMPSTRING, V("\377\376") }, END } },
	{ "BMPString, U+FDD0", { { 1, "2.5.4.3", V_ASN1_BMPSTRING, V("\375\320") }, END } },
	{ "BMPString, NUL terminator", { { 1, "2.5.4.3", V_ASN1_BMPSTRING, V("\000A\000\000") }, END } },
	{ "UniversalString, surrogate", { { 1, "2.5.4.3", V_ASN1_UNIVERSALSTRING, V("\000\000\330\000") }, END } },
	{ "UniversalString, U+10FFFF", { { 1, "2.5.4.3", V_ASN1_UNIVERSALSTRING, V("\000\020\377\377") }, END } },
	{ "short names 1", {
		{ 1, "2.5.4.3", U8, V("cn") }, { 1, "2.5.4.4", U8, V("sn") },
		{ 1, "2.5.4.5", PS, V("serial") }, { 1, "2.5.4.6", PS, V("c") },
		{ 1, "2.5.4.7", U8, V("l") }, { 1, "2.5.4.8", U8, V("st") },
		{ 1, "2.5.4.9", U8, V("street") }, { 1, "2.5.4.10", U8, V("o") },
		{ 1, "2.5.4.11", U8, V("ou") }, END } },
	{ "short names 2", {
		{ 1, "2.5.4.12", U8, V("title") }, { 1, "2.5.4.17", U8, V("pc") },
		{ 1, "2.5.4.42", U8, V("gn") }, { 1, "2.5.4.43", U8, V("in") },
		{ 1, "2.5.4.46", PS, V("dnq") }, { 1, "0.9.2342.19200300.100.1.1", U8, V("uid") },
		{ 1, "0.9.2342.19200300.100.1.25", IA5, V("dc") },
		{ 1, "1.2.840.113549.1.9.1", IA5, V("e") }, END } },
	{ "businessCategory and unstructuredName", {
		{ 1, "2.5.4.15", U8, V("bc") }, { 1, "1.2.840.113549.1.9.2", IA5, V("un") }, END } },
	{ "description, name and organizationIdentifier", {
		{ 1, "2.5.4.13", U8, V("d") }, { 1, "2.5.4.41", U8, V("n") },
		{ 1, "2.5.4.97", U8, V("org") }, END } },
	{ "EV jurisdiction types", {
		{ 1, "1.3.6.1.4.1.311.60.2.1.1", U8, V("l") },
		{ 1, "1.3.6.1.4.1.311.60.2.1.2", U8, V("s") },
		{ 1, "1.3.6.1.4.1.311.60.2.1.3", PS, V("US") }, END } },
	{ "object that is not an attribute type", {
		{ 1, "1.2.840.113549.1.1.1", U8, V("x") }, END } },
	{ "TrustedQSL object other than AROcallsign", {
		{ 1, TQSL_OID_BASE "4", U8, V("291") },
		{ 1, TQSL_OID_BASE "14", U8, V("US") }, END } },
	{ "two-arc OID 1.3 as a type", { { 1, "1.3", U8, V("x") }, END } },
	{ "short name that holds a slash", {
		{ 1, "1.2.840.113549.1.1.15", U8, V("x") }, END } },
	{ "unknown OID beside a TrustedQSL arc", {
		{ 1, TQSL_OID_BASE "15", U8, V("x") }, END } },
	{ "three 100-byte values, more than 255 characters", {
		{ 1, "2.5.4.3", U8, V(A100) }, { 1, "2.5.4.10", U8, V(B100) },
		{ 1, "2.5.4.11", U8, V(C100) }, END } },
	{ "first entry alone longer than 255 characters", {
		{ 1, "2.5.4.3", U8, V(A100 B100 C100) }, { 1, "2.5.4.10", U8, V("o") }, END } },
	/* "/CN=" + 120 + "/O=" + 128 = 255 characters, the most that fits. */
	{ "exactly 255 characters", {
		{ 1, "2.5.4.3", U8, V(A100 "aaaaaaaaaaaaaaaaaaaa") },
		{ 1, "2.5.4.10", U8, V(B100 "bbbbbbbbbbbbbbbbbbbbbbbbbbbb") }, END } },
	{ "256 characters", {
		{ 1, "2.5.4.3", U8, V(A100 "aaaaaaaaaaaaaaaaaaaa") },
		{ 1, "2.5.4.10", U8, V(B100 "bbbbbbbbbbbbbbbbbbbbbbbbbbbbb") }, END } },
	{ "escapes push the second entry past 255 characters", {
		{ 1, "2.5.4.3", U8, V(A100 "aaaaaaaaaaaaaaaaaaaa") },
		{ 1, "2.5.4.10", U8, V(B100 "bbbbbbbbbbbbbbbbbbbbbbbbbbb/") }, END } },
	{ "a later short entry after one that did not fit", {
		{ 1, "2.5.4.3", U8, V(A100 A100) }, { 1, "2.5.4.10", U8, V(B100) },
		{ 1, "2.5.4.11", U8, V("c") }, END } },
};

/* Names given as DER, for forms the encoder above does not write. */
static const char *raw_cases[][2] = {
	{ "empty RDN before a CN", "300e3100310a300806035504030c0141" },
	{ "non-minimal length", "300d310b300906035504030c810141" },
	{ "indefinite-length constructed UTF8String", "3010310e300c06035504032c800c01410000" },
	{ "high tag number 31", "300d310b300906035504031f1f0141" },
	{ "universal tag 0", "300c310a30080603550403000141" },
	{ "application class tag", "300c310a30080603550403410141" },
	{ "UTF8String nested 5 constructed levels deep", "30163114301206035504032c0b2c092c072c052c030c0141" },
	{ "UTF8String nested 6 constructed levels deep", "30183116301406035504032c0d2c0b2c092c072c052c030c0141" },
	{ "UTF8String nested 7 constructed levels deep", "301a3118301606035504032c0f2c0d2c0b2c092c072c052c030c0141" },
	{ "EOC inside a definite-length constructed UTF8String", "3010310e300c06035504032c050c01410000" },
	{ "context-specific piece in a constructed UTF8String", "3011310f300d06035504032c060c0141800142" },
	{ "universal tag 0 piece in a constructed UTF8String", "300e310c300a06035504032c03000141" },
};

static unsigned char der[8192];

/* put writes a tag and a DER length. */
static int put(unsigned char *p, int tag, int len) {
	int n = 0;
	p[n++] = (unsigned char)tag;
	if (len < 0x80) {
		p[n++] = (unsigned char)len;
	} else if (len < 0x100) {
		p[n++] = 0x81;
		p[n++] = (unsigned char)len;
	} else {
		p[n++] = 0x82;
		p[n++] = (unsigned char)(len >> 8);
		p[n++] = (unsigned char)len;
	}
	return n;
}

/* wrap prefixes buf[0:len] with a tag and length, in place. */
static int wrap(unsigned char *buf, int len, int tag) {
	unsigned char hdr[4];
	int h = put(hdr, tag, len);
	memmove(buf + h, buf, len);
	memcpy(buf, hdr, h);
	return h + len;
}

static int encode_ent(unsigned char *out, const struct ent *e) {
	ASN1_OBJECT *obj = OBJ_txt2obj(e->oid, 1);
	unsigned char *p = out;
	int n = i2d_ASN1_OBJECT(obj, &p);
	ASN1_OBJECT_free(obj);
	n += put(out + n, e->tag, e->len);
	memcpy(out + n, e->val, e->len);
	n += e->len;
	return wrap(out, n, 0x30);
}

/* encode_name writes the closed RDNs at out[0:n] and the open one after them. */
static int encode_name(unsigned char *out, const struct ent *ents) {
	int n = 0, cur = 0;
	for (int i = 0; ents[i].oid != NULL; i++) {
		if (ents[i].rdn && i > 0) {
			n += wrap(out + n, cur, 0x31);
			cur = 0;
		}
		cur += encode_ent(out + n + cur, &ents[i]);
	}
	if (cur > 0)
		n += wrap(out + n, cur, 0x31);
	return wrap(out, n, 0x30);
}

static void print_der(const char *label, int n) {
	printf("# %s\n", label);
	for (int j = 0; j < n; j++)
		printf("%02x", der[j]);
	const unsigned char *p = der;
	X509_NAME *name = d2i_X509_NAME(NULL, &p, n);
	if (name == NULL) {
		printf("\td2i failed\n");
		return;
	}
	char buf[256];
	char *cp = X509_NAME_oneline(name, buf, sizeof buf);
	printf("\t%s\n", cp == NULL ? "NULL" : buf);
	X509_NAME_free(name);
}

static void print_case(const char *label, const struct ent *ents) {
	print_der(label, encode_name(der, ents));
}

static void print_raw(const char *label, const char *hex) {
	int n = 0;
	for (; hex[2 * n] != '\0'; n++)
		sscanf(hex + 2 * n, "%2hhx", &der[n]);
	print_der(label, n);
}

int main(void) {
	for (size_t i = 0; i < sizeof custom_objects / sizeof custom_objects[0]; i++)
		if (OBJ_create(custom_objects[i][0], custom_objects[i][1], custom_objects[i][2]) == 0)
			return 1;
	for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
		print_case(cases[i].label, cases[i].ents);
	for (size_t i = 0; i < sizeof raw_cases / sizeof raw_cases[0]; i++)
		print_raw(raw_cases[i][0], raw_cases[i][1]);
	/* Every primitive universal tag, with the one content byte "A". */
	for (int tag = 1; tag <= 30; tag++) {
		char label[40];
		struct ent ents[2] = { { 1, "2.5.4.3", tag, "A", 1 }, END };
		snprintf(label, sizeof label, "universal tag %d, content A", tag);
		print_case(label, ents);
	}
	return 0;
}
