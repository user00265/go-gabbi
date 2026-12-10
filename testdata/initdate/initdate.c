/*
 * Prints what TrustedQSL's tqsl_initDate (tqsllib.cpp:954-998) gives for each
 * input below: the input's bytes in hex, a tab, then the date as
 * YYYY-MM-DD or "error" when tqsl_initDate returns nonzero. TrustedQSL reads
 * a certificate's QSONotBeforeDate and QSONotAfterDate extensions with it
 * (openssl_cert.cpp:1966-2014). The output is committed as tqsl-2.8.8.txt and
 * read by TestInitDateMatchesTrustedQSL.
 *
 * Regenerate in the TrustedQSL 2.8.8 image (header line first, then the
 * program's output):
 *   podman run --rm --network=none -v "$PWD":/w:Z -w /w \
 *     "$(sh ../tqsl/image.sh 2.8.8)" sh -c \
 *     'g++ -x c++ -O0 -I"$TQSL_INC" -o /tmp/initdate initdate.c -L"$TQSL_LIB" -ltqsllib &&
 *      { echo "# TrustedQSL 2.8.8 tqsl_initDate, $(g++ --version | head -1)"
 *        LD_LIBRARY_PATH="$TQSL_LIB" /tmp/initdate; } > tqsl-2.8.8.txt'
 *
 * Inputs are C string literals; an embedded NUL cannot be listed.
 */
#include <stdio.h>
#include <string.h>
#include <tqsllib.h>

static const char *inputs[] = {
	"2020-05-14",
	"20200514",
	"2020-5-4",
	"2020-02-29",
	"2021-02-29",
	"2020-02-30",
	"2020-02-31",
	"2020-02-32",
	"2020-04-31",
	"2020-00-10",
	"2020-13-10",
	"2020-01-00",
	"0000-01-01",
	"0001-01-01",
	"1-1-1",
	"9999-12-31",
	"10000-01-01",
	" 2020-05-14",
	"\t2020-05-14",
	"+2020-+05-+14",
	"2020- 5- 4",
	"2020-05-14garbage",
	"2020-05-14 ",
	"2020-05-14-01",
	"2020-05",
	"2020-05-",
	"2020--05-14",
	"-2020-05-14",
	"2020/05/14",
	"x",
	"",
	"-",
	"--",
	"2020-x-14",
	"2020-05-x",
	"2020051",
	"202005144",
	"2020 514",
	"20201301",
	"2020ab14",
	"20200230",
	"20200231",
	"2020050x",
	"+2020514",
	"    0514",
	"4294969316-01-01",
	"2020-4294967297-01",
	"2020-01-4294967297",
	"99999999999999999999-01-01",
	"9223372036854775807-01-01",
	"-9223372036854775808-01-01",
	"-99999999999999999999-01-01",
	"2020--4294967295-01",
	"2020-01--4294967295",
	"2020-01--9223372036854775807",
	"2020-01--9223372036854775808",
	"2020-01--99999999999999999999",
	"2020-01-9223372036854775807",
	"2020-01-9223372036854775808",
	"2020-01-14\001",
	"0x7e4-01-01",
};

int main(void) {
	for (size_t i = 0; i < sizeof inputs / sizeof inputs[0]; i++) {
		tQSL_Date d;
		for (const char *p = inputs[i]; *p; p++)
			printf("%02x", (unsigned char)*p);
		if (tqsl_initDate(&d, inputs[i]))
			printf("\terror\n");
		else
			printf("\t%04d-%02d-%02d\n", d.year, d.month, d.day);
	}
	return 0;
}
