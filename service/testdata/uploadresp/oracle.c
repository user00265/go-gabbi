/*
 * Runs TrustedQSL's server-reply patterns through PCRE2 the way wxWidgets
 * 3.2 does, and prints what each gives for every body in bodies.txt.
 *
 * Patterns (apps/tqsl_prefs.h:71-73 and 81, apps/tqsl.cpp:3251-3252), each
 * compiled by wxRegEx with wxRE_DEFAULT (wxRE_ADVANCED for the last two,
 * which changes nothing for these texts). wx 3.2's wx_regcomp passes
 * PCRE2_UTF | PCRE2_ALT_BSUX, plus PCRE2_DOTALL because wxRE_NEWLINE is not
 * set. The Debian wxWidgets build keeps strings as wchar_t, so it uses
 * PCRE2's 32-bit library; so does this program.
 *
 * A body is turned into text the way apps/tqsl.cpp:3246 and 3961 do:
 * wxString::FromAscii(std::string::c_str()). That stops at the first NUL and
 * maps each byte to the code point with the same value.
 *
 * Output, one line per body and step, tab separated: label, step, result.
 * A result is "nomatch", "error:N" (a PCRE2 error, which wxRegEx::Matches
 * reports as no match), or "match:" followed by the groups separated by
 * colons. A group is its bytes in hex (each code point is below 256), or
 * "#LEN/FNV64" for more than 64 bytes. Steps:
 *   subject  length of the text after the NUL cut
 *   status   uplStatusRE, group 1
 *   accepted yes or no: group 1 lowercased and trimmed equals "accepted"
 *   message  uplMessageRE, group 1 (not trimmed)
 *   stripped the message after Trim and stripSpacesRE.ReplaceAll
 *   cert     certUploadRE on the stripped message, groups 1 and 2 trimmed
 *   certstatus  checkStatusRE, group 1 trimmed (apps/tqsl.cpp:3961-3966)
 *
 * The 32-bit PCRE2 functions are declared here from pcre2.h 10.49 because
 * the image has the runtime library and no header. Regenerate in the
 * TrustedQSL 2.8.7 image, which carries libpcre2-32 and wxWidgets 3.2, with
 * the first line of pcre2.txt naming the versions:
 *   podman run --rm --network=none -v "$PWD":/w:Z -w /w \
 *     "$(sh ../../../testdata/tqsl/image.sh 2.8.7)" sh -c '
 *     gcc -O0 -Wall -o /tmp/oracle oracle.c -l:libpcre2-32.so.0 &&
 *     { printf "# libpcre2-32-0 %s, libwxbase3.2-1t64 %s, %s\n" \
 *         "$(dpkg-query -W -f="\${Version}" libpcre2-32-0)" \
 *         "$(dpkg-query -W -f="\${Version}" libwxbase3.2-1t64)" \
 *         "$(gcc --version | head -1)"; /tmp/oracle bodies.txt; } > pcre2.txt'
 * Build the program outside the repository and do not commit it.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <string.h>

typedef struct pcre2_real_code pcre2_code;
typedef struct pcre2_real_match_data pcre2_match_data;

#define PCRE2_ALT_BSUX 0x00000002u
#define PCRE2_DOTALL 0x00000020u
#define PCRE2_UTF 0x00080000u
#define PCRE2_ERROR_NOMATCH (-1)
#define PCRE2_ZERO_TERMINATED (~(size_t)0)
#define PCRE2_UNSET (~(size_t)0)

pcre2_code *pcre2_compile_32(const uint32_t *, size_t, uint32_t, int *, size_t *, void *);
void pcre2_code_free_32(pcre2_code *);
pcre2_match_data *pcre2_match_data_create_from_pattern_32(const pcre2_code *, void *);
void pcre2_match_data_free_32(pcre2_match_data *);
int pcre2_match_32(const pcre2_code *, const uint32_t *, size_t, size_t, uint32_t, pcre2_match_data *, void *);
size_t *pcre2_get_ovector_pointer_32(pcre2_match_data *);

#define UPL_STATUS "<!-- .UPL.\\s*([^-]+)\\s*-->"
#define UPL_MESSAGE "<!-- .UPLMESSAGE.\\s*(.+)\\s*-->"
#define STRIP_SPACES "\\n +"
#define CERT_UPLOAD "(Started processing.*)\\n(.*Your certificate request contains error.*)"
#define CERT_CHECK ".*<Status>(.*)</Status>.*"

typedef struct {
	uint32_t *p;
	size_t n;
} text;

static uint32_t *widen(const char *s, size_t n)
{
	uint32_t *w = malloc((n + 1) * sizeof *w);
	for (size_t i = 0; i < n; i++)
		w[i] = (unsigned char)s[i];
	w[n] = 0;
	return w;
}

static pcre2_code *compile(const char *pat)
{
	uint32_t *w = widen(pat, strlen(pat));
	int code;
	size_t off;
	pcre2_code *re = pcre2_compile_32(w, PCRE2_ZERO_TERMINATED, PCRE2_UTF | PCRE2_ALT_BSUX | PCRE2_DOTALL, &code, &off, NULL);
	free(w);
	if (!re) {
		fprintf(stderr, "compile %s: error %d at %zu\n", pat, code, off);
		exit(1);
	}
	return re;
}

/* Like wx_regexec: 1 on a match, 0 on no match or an error (code in *rc). */
static int search(pcre2_code *re, const uint32_t *s, size_t n, size_t ov[], int ngroups, int *rc)
{
	pcre2_match_data *md = pcre2_match_data_create_from_pattern_32(re, NULL);
	*rc = pcre2_match_32(re, s, n, 0, 0, md, NULL);
	int ok = *rc >= 0;
	if (ok) {
		size_t *v = pcre2_get_ovector_pointer_32(md);
		for (int i = 0; i < 2 * (ngroups + 1); i++)
			ov[i] = v[i];
	}
	pcre2_match_data_free_32(md);
	return ok;
}

static int issp(uint32_t c) { return c == ' ' || (c >= '\t' && c <= '\r'); }

/* wxString::Trim(true).Trim(false): wxSafeIsspace is below 127 and iswspace. */
static void trim(const uint32_t **p, size_t *n)
{
	while (*n && issp((*p)[*n - 1]))
		(*n)--;
	while (*n && issp(**p)) {
		(*p)++;
		(*n)--;
	}
}

static void group(const uint32_t *p, size_t n)
{
	if (n > 64) {
		uint64_t h = 1469598103934665603ull;
		for (size_t i = 0; i < n; i++)
			h = (h ^ p[i]) * 1099511628211ull;
		printf("#%zu/%016llx", n, (unsigned long long)h);
		return;
	}
	for (size_t i = 0; i < n; i++)
		printf("%02x", p[i]);
}

static void report(const char *label, const char *step, int ok, int rc)
{
	printf("%s\t%s\t", label, step);
	if (ok)
		printf("match:");
	else
		printf(rc == PCRE2_ERROR_NOMATCH ? "nomatch\n" : "error:%d\n", rc);
}

/* Reads one escaped field: \n \r \t \v \f \0 \\ \xNN. */
static char *unescape(const char *s, size_t *n, const char *label)
{
	char *o = malloc(strlen(s) + 1);
	size_t k = 0;
	for (; *s; s++) {
		if (*s != '\\') {
			o[k++] = *s;
			continue;
		}
		s++;
		unsigned v;
		switch (*s) {
		case 'n': o[k++] = '\n'; break;
		case 'r': o[k++] = '\r'; break;
		case 't': o[k++] = '\t'; break;
		case 'v': o[k++] = '\v'; break;
		case 'f': o[k++] = '\f'; break;
		case '0': o[k++] = 0; break;
		case '\\': o[k++] = '\\'; break;
		case 'x':
			if (!isxdigit((unsigned char)s[1]) || !isxdigit((unsigned char)s[2])) {
				fprintf(stderr, "%s: \\x needs two hex digits\n", label);
				exit(1);
			}
			sscanf(s + 1, "%2x", &v);
			o[k++] = (char)v;
			s += 2;
			break;
		default:
			fprintf(stderr, "%s: bad escape \\%c\n", label, *s);
			exit(1);
		}
	}
	*n = k;
	return o;
}

int main(int argc, char **argv)
{
	if (argc != 2) {
		fprintf(stderr, "usage: oracle bodies.txt\n");
		return 2;
	}
	FILE *f = fopen(argv[1], "r");
	if (!f) {
		perror(argv[1]);
		return 1;
	}
	pcre2_code *status = compile(UPL_STATUS), *message = compile(UPL_MESSAGE), *strip = compile(STRIP_SPACES),
		   *cert = compile(CERT_UPLOAD), *check = compile(CERT_CHECK);
	char *line = NULL;
	size_t cap = 0;
	ssize_t len;
	while ((len = getline(&line, &cap, f)) > 0) {
		if (line[len - 1] == '\n')
			line[--len] = 0;
		if (line[0] == '#' || line[0] == 0)
			continue;
		/* label TAB prefix [TAB unit TAB count [TAB suffix]] */
		char *fld[5] = {line, NULL, NULL, NULL, NULL};
		int nf = 1;
		for (char *c = line; *c && nf < 5; c++)
			if (*c == '\t') {
				*c = 0;
				fld[nf++] = c + 1;
			}
		const char *label = fld[0];
		if (nf < 2) {
			fprintf(stderr, "%s: no body field\n", label);
			return 1;
		}
		size_t pn, un = 0, sn = 0, count = nf > 3 ? strtoul(fld[3], NULL, 10) : 0;
		char *prefix = unescape(fld[1], &pn, label), *unit = nf > 2 ? unescape(fld[2], &un, label) : NULL,
		     *suffix = nf > 4 ? unescape(fld[4], &sn, label) : NULL;
		size_t bn = pn + un * count + sn;
		char *body = malloc(bn + 1);
		memcpy(body, prefix, pn);
		for (size_t i = 0; i < count; i++)
			memcpy(body + pn + i * un, unit, un);
		if (sn)
			memcpy(body + pn + un * count, suffix, sn);
		/* std::string::c_str() ends at the first NUL for FromAscii. */
		size_t n = 0;
		while (n < bn && body[n])
			n++;
		uint32_t *s = widen(body, n);
		size_t ov[8];
		int rc;

		printf("%s\tsubject\t%zu\n", label, n);
		int ok = search(status, s, n, ov, 1, &rc);
		report(label, "status", ok, rc);
		if (ok) {
			group(s + ov[2], ov[3] - ov[2]);
			printf("\n");
			const uint32_t *g = s + ov[2];
			size_t gn = ov[3] - ov[2];
			trim(&g, &gn);
			static const char want[] = "accepted";
			int yes = gn == 8;
			for (size_t i = 0; yes && i < gn; i++) {
				uint32_t c = g[i];
				if (c >= 'A' && c <= 'Z')
					c += 32;
				yes = c == (unsigned char)want[i];
			}
			printf("%s\taccepted\t%s\n", label, yes ? "yes" : "no");
		}
		ok = search(message, s, n, ov, 1, &rc);
		report(label, "message", ok, rc);
		if (ok) {
			group(s + ov[2], ov[3] - ov[2]);
			printf("\n");
			const uint32_t *m = s + ov[2];
			size_t mn = ov[3] - ov[2];
			trim(&m, &mn);
			/* wxRegExImpl::Replace: match on the rest of the text, repeatedly. */
			uint32_t *out = malloc((mn + 1) * sizeof *out);
			size_t on = 0, pos = 0;
			while (search(strip, m + pos, mn - pos, ov, 0, &rc)) {
				memcpy(out + on, m + pos, ov[0] * sizeof *out);
				on += ov[0];
				out[on++] = '\n';
				pos += ov[1];
			}
			memcpy(out + on, m + pos, (mn - pos) * sizeof *out);
			on += mn - pos;
			printf("%s\tstripped\tmatch:", label);
			group(out, on);
			printf("\n");
			ok = search(cert, out, on, ov, 2, &rc);
			report(label, "cert", ok, rc);
			if (ok) {
				for (int i = 1; i <= 2; i++) {
					const uint32_t *g = out + ov[2 * i];
					size_t gn = ov[2 * i + 1] - ov[2 * i];
					trim(&g, &gn);
					group(g, gn);
					printf(i == 1 ? ":" : "\n");
				}
			}
			free(out);
		}
		ok = search(check, s, n, ov, 1, &rc);
		report(label, "certstatus", ok, rc);
		if (ok) {
			const uint32_t *g = s + ov[2];
			size_t gn = ov[3] - ov[2];
			trim(&g, &gn);
			group(g, gn);
			printf("\n");
		}
		free(prefix);
		free(unit);
		free(suffix);
		free(body);
		free(s);
	}
	return 0;
}
