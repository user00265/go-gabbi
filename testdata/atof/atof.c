/*
 * Prints what the C library's atof returns for each input below, in the C
 * locale: the input's bytes in hex, a tab, then the IEEE-754 bits of the
 * result as 16 hex digits, or "nan" for a NaN. The output is committed as
 * glibc.txt and read by TestAtofMatchesGlibc, which checks go-gabbi's atof
 * against it. TrustedQSL reads FREQ with atof (tqslconvert.cpp:994, 998).
 *
 * Regenerate (header line first, then the program's output):
 *   gcc -O0 -o /tmp/atof-oracle atof.c
 *   { echo "# glibc $(ldd --version | head -1 | awk '{print $NF}'), $(gcc --version | head -1)"
 *     /tmp/atof-oracle; } > glibc.txt
 *
 * Inputs are C string literals; an embedded NUL cannot be listed.
 */
#include <locale.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *inputs[] = {
	"",
	" ",
	".",
	"-",
	"+",
	"abc",
	"0",
	"0.0",
	"-0",
	"00",
	".0",
	"0.",
	"14.074",
	" 14.074",
	"\01114.074",
	"+14.074",
	"-14.074",
	"14,074",
	"14.074MHz",
	"14.074 ",
	"1.4e1",
	"1e3",
	"1E3",
	"1e",
	"1e+",
	"1e-",
	"1e+2",
	"1e-2",
	"1.e2",
	".5e1",
	"e5",
	"0e5",
	"0x",
	"0x0",
	"0x1A",
	"0X1a",
	"0x.8",
	"0x1p3",
	"0x1P-1",
	"0x1p",
	"0xg",
	"0x.",
	"x1",
	"inf",
	"INF",
	"Infinity",
	"infinit",
	"-inf",
	"+inf",
	"in",
	"nan",
	"NAN",
	"nan(1)",
	"-nan",
	"na",
	"1e400",
	"-1e400",
	"1e-400",
	"4.9e-324",
	"1e308",
	"1.7976931348623157e308",
	"1.8e308",
	"9e9",
	"20M",
	"2190M",
	"70CM",
	"1.25M",
	"SUBMM",
	"3CM",
	"6MM",
	"2.0",
	"2.1",
	"1..2",
	"1.2.3",
	"..5",
	"0.137",
	"10000",
	"300000",
	"5.",
	".5",
	"--5",
	"+-5",
	"- 5",
	"5-",
	"0b101",
	"1_000",
	"\331\241\331\244",
	"1e5000",
	"0x1p5000",
	"0x1p-5000",
	"0x0p0",
	"0x00.00",
	"0x.0",
	".e1",
	"0e",
	"0.e-0",
	"1d3",
	"1f",
	"0x1.8",
	"0x1.8p1",
	"14.074abc",
	"  3.5",
	"+2",
	"-2.5",
	"14.074.5",
	"+.5e1",
	"0x1P",
	"infx",
	"0x1p-1075",
	"0x1.8p-1075",
	"2.4703282292062328e-324",
	"1e99999999999999999999",
	"0x1p-99999999999",
	"-0x",
	"+0x.",
	"0x1.",
	"0x1p+",
	"00x1",
	".0x1",
	"INFINITYx",
	"nan(123)",
	"\013\014 5",
	" 14.074 ",
	"-0.0",
	"1e+0",
};

int main(void) {
	setlocale(LC_ALL, "C");
	for (size_t i = 0; i < sizeof inputs / sizeof inputs[0]; i++) {
		for (const char *p = inputs[i]; *p; p++)
			printf("%02x", (unsigned char)*p);
		double v = atof(inputs[i]);
		uint64_t bits;
		memcpy(&bits, &v, sizeof bits);
		if (v != v)
			printf("\tnan\n");
		else
			printf("\t%016llx\n", (unsigned long long)bits);
	}
	return 0;
}
