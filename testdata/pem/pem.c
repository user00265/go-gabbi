/*
 * Prints whether OpenSSL's PEM_read_bio_X509 reads a certificate from each
 * text below. TrustedQSL reads every certificate element of a .tq6 file this
 * way (openssl_cert.cpp:409-458, the call at 424). Each text is built from
 * ../ca/0a.der, a public ARRL CA certificate, as 64-character base64 lines
 * with one change. For each text the output is a "#" line with its label,
 * then the text's bytes in hex, a tab, "OK" or "FAIL", a tab, and OpenSSL's
 * reason for a failure ("-" when none is queued). The output is committed as
 * openssl.txt and read by TestFirstPEMCertMatchesOpenSSL.
 *
 * TrustedQSL passes no password callback, so for an encrypted block OpenSSL
 * would prompt on a terminal. The program passes a callback that gives no
 * password, which is what happens when there is no terminal.
 *
 * Regenerate in the TrustedQSL 2.8.8 image, which has the OpenSSL headers
 * (header line first, then the program's output):
 *   podman run --rm --network=none -v "$PWD/..":/w:Z -w /w/pem \
 *     "$(sh ../tqsl/image.sh 2.8.8)" sh -c \
 *     'gcc -O0 -o /tmp/pem pem.c -lcrypto &&
 *      { echo "# $(openssl version), $(gcc --version | head -1)"; /tmp/pem; } > openssl.txt'
 */
#include <stdio.h>
#include <string.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

static char b64[4096];
static int nlines;
static char out[16384];
static size_t n;

static void put(const char *s) {
	size_t l = strlen(s);
	memcpy(out + n, s, l);
	n += l;
}

/* line appends s and a newline. */
static void line(const char *s) {
	put(s);
	put("\n");
}

/* body appends base64 lines [from, to) of width w, each ending in end. */
static void body_w(int from, int to, int w, const char *pre, const char *end) {
	int len = (int)strlen(b64);
	for (int i = from * w; i < to * w && i < len; i += w) {
		char buf[128];
		int k = len - i < w ? len - i : w;
		memcpy(buf, b64 + i, k);
		buf[k] = 0;
		put(pre);
		put(buf);
		put(end);
	}
}

static void body(int from, int to) {
	body_w(from, to, 64, "", "\n");
}

#define BEGIN "-----BEGIN CERTIFICATE-----"
#define END "-----END CERTIFICATE-----"
#define KBEGIN "-----BEGIN PUBLIC KEY-----"
#define KEND "-----END PUBLIC KEY-----"
/* 48 bytes of 0x07 in base64: one 64-character line. */
#define KLINE "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH"

static void cert(void) {
	line(BEGIN);
	body(0, nlines);
	line(END);
}

static const char *labels[] = {
	"plain",
	"Comment header",
	"Comment header and blank line",
	"Proc-Type header",
	"blank line inside the body",
	"white-space line inside the body",
	"blank line before END",
	"blank line after BEGIN",
	"two blank lines after BEGIN",
	"blank lines after BEGIN and inside",
	"blank line after BEGIN, 76-character lines",
	"blank line after BEGIN, short line inside",
	"short line inside, no blank line",
	"76-character lines",
	"one line",
	"colon inside the body",
	"trailing spaces on body lines",
	"CRLF line ends",
	"text after END on the END line",
	"text on the line after END",
	"leading space on body lines",
	"tab inside a body line",
	"trailing spaces after BEGIN and END",
	"no newline after END",
	"text before BEGIN",
	"key with Comment header and blank line first",
	"key with blank line inside first",
	"key with Comment header and no blank line first",
	"key with two blank lines first",
	"key with blank line and a long line first",
	"key with blank line before END first",
	"key with no body first",
	"byte 0xE9 at the end of a body line",
	"254 spaces before the first body line, short line inside",
	"253 spaces before the first body line, short line inside",
	"254 spaces before the first body line",
	"300 spaces after BEGIN",
};

static void spaces(int k) {
	while (k-- > 0)
		put(" ");
}

/* split appends body lines 0 to 1, line 2 split after 10 characters, and the
 * rest. */
static void split(void) {
	char buf[64];
	body(0, 2);
	memcpy(buf, b64 + 128, 10); buf[10] = 0; line(buf);
	memcpy(buf, b64 + 138, 54); buf[54] = 0; line(buf);
	body(3, nlines);
}

static void build(int c) {
	char buf[256];
	n = 0;
	switch (c) {
	case 0: cert(); break;
	case 1: line(BEGIN); line("Comment: x"); body(0, nlines); line(END); break;
	case 2: line(BEGIN); line("Comment: x"); line(""); body(0, nlines); line(END); break;
	case 3:
		line(BEGIN); line("Proc-Type: 4,ENCRYPTED");
		line("DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF"); line("");
		body(0, nlines); line(END); break;
	case 4: line(BEGIN); body(0, 3); line(""); body(3, nlines); line(END); break;
	case 5: line(BEGIN); body(0, 3); line("   "); body(3, nlines); line(END); break;
	case 6: line(BEGIN); body(0, nlines); line(""); line(END); break;
	case 7: line(BEGIN); line(""); body(0, nlines); line(END); break;
	case 8: line(BEGIN); line(""); line(""); body(0, nlines); line(END); break;
	case 9: line(BEGIN); line(""); body(0, 3); line(""); body(3, nlines); line(END); break;
	case 10: line(BEGIN); line(""); body_w(0, 100, 76, "", "\n"); line(END); break;
	case 11:
	case 12:
		line(BEGIN);
		if (c == 11)
			line("");
		body(0, 2);
		memcpy(buf, b64 + 128, 10); buf[10] = 0; line(buf);
		memcpy(buf, b64 + 138, 54); buf[54] = 0; line(buf);
		body(3, nlines); line(END); break;
	case 13: line(BEGIN); body_w(0, 100, 76, "", "\n"); line(END); break;
	case 14: line(BEGIN); line(b64); line(END); break;
	case 15: line(BEGIN); body(0, 3); line("ab:cd"); body(3, nlines); line(END); break;
	case 16: line(BEGIN); body_w(0, nlines, 64, "", "  \n"); line(END); break;
	case 17: put(BEGIN "\r\n"); body_w(0, nlines, 64, "", "\r\n"); put(END "\r\n"); break;
	case 18: line(BEGIN); body(0, nlines); line(END " trailing"); line("more"); break;
	case 19: cert(); line("garbage"); break;
	case 20: line(BEGIN); body_w(0, nlines, 64, " ", "\n"); line(END); break;
	case 21:
		line(BEGIN);
		memcpy(buf, b64, 10); buf[10] = '\t'; memcpy(buf + 11, b64 + 10, 54); buf[65] = 0;
		line(buf); body(1, nlines); line(END); break;
	case 22: line(BEGIN "  "); body(0, nlines); line(END "  "); break;
	case 23: line(BEGIN); body(0, nlines); put(END); break;
	case 24: line("Subject: notes"); line("more notes"); cert(); break;
	case 25: line(KBEGIN); line("Comment: x"); line(""); line(KLINE); line(KEND); cert(); break;
	case 26: line(KBEGIN); line(KLINE); line(KLINE); line(""); line(KLINE); line(KEND); cert(); break;
	case 27: line(KBEGIN); line("Comment: x"); line(KLINE); line(KEND); cert(); break;
	case 28: line(KBEGIN); line(""); line(""); line(KLINE); line(KEND); cert(); break;
	case 29: line(KBEGIN); line(""); line(KLINE KLINE); line(KEND); cert(); break;
	case 30: line(KBEGIN); line(KLINE); line(""); line(KEND); cert(); break;
	case 31: line(KBEGIN); line(KEND); cert(); break;
	case 32: line(BEGIN); body(0, 1); out[n - 1] = (char)0xE9; put("\n"); body(1, nlines); line(END); break;
	case 33: line(BEGIN); spaces(254); split(); line(END); break;
	case 34: line(BEGIN); spaces(253); split(); line(END); break;
	case 35: line(BEGIN); spaces(254); body(0, nlines); line(END); break;
	case 36: line(BEGIN); spaces(300); line(""); body(0, nlines); line(END); break;
	}
}

static int no_password(char *buf, int size, int rwflag, void *u) {
	(void)buf; (void)size; (void)rwflag; (void)u;
	return -1;
}

int main(void) {
	FILE *f = fopen("../ca/0a.der", "rb");
	unsigned char der[4096];
	if (f == NULL)
		return 1;
	int dlen = (int)fread(der, 1, sizeof der, f);
	fclose(f);
	EVP_EncodeBlock((unsigned char *)b64, der, dlen);
	nlines = ((int)strlen(b64) + 63) / 64;
	for (int c = 0; c < (int)(sizeof labels / sizeof labels[0]); c++) {
		build(c);
		printf("# %s\n", labels[c]);
		for (size_t i = 0; i < n; i++)
			printf("%02x", (unsigned char)out[i]);
		ERR_clear_error();
		BIO *b = BIO_new_mem_buf(out, (int)n);
		X509 *x = PEM_read_bio_X509(b, NULL, no_password, NULL);
		const char *r = ERR_reason_error_string(ERR_peek_last_error());
		printf("\t%s\t%s\n", x ? "OK" : "FAIL", x ? "-" : (r ? r : "-"));
		X509_free(x);
		BIO_free(b);
	}
	return 0;
}
