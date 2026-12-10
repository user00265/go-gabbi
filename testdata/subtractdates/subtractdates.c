/*
 * Prints what TrustedQSL's tqsl_subtractDates (tqsllib.cpp:917-948) gives
 * for each pair of dates below: the first date, the second date, then the
 * day count, all separated by tabs. The count is the second date minus the
 * first, negative when the second is earlier. TrustedQSL's renewal check
 * calls it with the certificate's expiry date and today's UTC date
 * (openssl_cert.cpp:977). The output is committed as tqsl-2.8.8.txt and read
 * by TestSubtractDatesMatchesTrustedQSL.
 *
 * Regenerate in the TrustedQSL 2.8.8 image (header line first, then the
 * program's output):
 *   podman run --rm --network=none -v "$PWD":/w:Z -w /w \
 *     "$(sh ../tqsl/image.sh 2.8.8)" sh -c \
 *     'g++ -x c++ -O0 -I"$TQSL_INC" -o /tmp/subtractdates subtractdates.c -L"$TQSL_LIB" -ltqsllib &&
 *      { echo "# TrustedQSL 2.8.8 tqsl_subtractDates, $(g++ --version | head -1)"
 *        LD_LIBRARY_PATH="$TQSL_LIB" /tmp/subtractdates; } > tqsl-2.8.8.txt'
 *
 * The listed pairs cover a leap day, century years that are and are not leap
 * years, a year boundary and equal dates. A fixed generator adds 300 more
 * pairs between 1950 and 2100.
 */
#include <stdio.h>
#include <tqsllib.h>

static const int fixed[][6] = {
	{ 2020, 5, 14, 2020, 5, 14 },
	{ 2020, 5, 14, 2020, 5, 15 },
	{ 2020, 5, 15, 2020, 5, 14 },
	{ 2020, 2, 28, 2020, 3, 1 },
	{ 2021, 2, 28, 2021, 3, 1 },
	{ 2019, 12, 31, 2020, 1, 1 },
	{ 2020, 12, 31, 2021, 1, 1 },
	{ 2020, 1, 1, 2020, 12, 31 },
	{ 2020, 1, 1, 2021, 1, 1 },
	{ 2019, 1, 1, 2020, 1, 1 },
	{ 2019, 3, 1, 2020, 3, 1 },
	{ 2019, 2, 28, 2020, 2, 29 },
	{ 2020, 2, 29, 2021, 2, 28 },
	{ 2000, 2, 28, 2000, 3, 1 },
	{ 1900, 2, 28, 1900, 3, 1 },
	{ 2100, 2, 28, 2100, 3, 1 },
	{ 1999, 12, 31, 2000, 12, 31 },
	{ 2099, 12, 31, 2100, 12, 31 },
	{ 2023, 11, 20, 2024, 5, 18 },
	{ 2023, 11, 20, 2024, 5, 17 },
	{ 2023, 11, 20, 2024, 5, 19 },
	{ 2025, 8, 4, 2026, 2, 1 },
	{ 2025, 8, 4, 2026, 1, 31 },
	{ 2024, 9, 1, 2025, 2, 28 },
	{ 2024, 9, 1, 2025, 2, 27 },
	{ 1945, 11, 15, 2026, 12, 9 },
	{ 1, 1, 1, 9999, 12, 31 },
};

int
main(void) {
	tQSL_Date a, b;
	int diff;
	unsigned long s = 12345;
	int i;

	for (i = 0; i < (int)(sizeof fixed / sizeof fixed[0]) + 300; i++) {
		if (i < (int)(sizeof fixed / sizeof fixed[0])) {
			a.year = fixed[i][0]; a.month = fixed[i][1]; a.day = fixed[i][2];
			b.year = fixed[i][3]; b.month = fixed[i][4]; b.day = fixed[i][5];
		} else {
			/* Days 1 to 28 keep every pair a real date. */
			s = s * 1103515245UL + 12345UL;
			a.year = 1950 + (s >> 16) % 151;
			s = s * 1103515245UL + 12345UL;
			a.month = 1 + (s >> 16) % 12;
			s = s * 1103515245UL + 12345UL;
			a.day = 1 + (s >> 16) % 28;
			s = s * 1103515245UL + 12345UL;
			b.year = 1950 + (s >> 16) % 151;
			s = s * 1103515245UL + 12345UL;
			b.month = 1 + (s >> 16) % 12;
			s = s * 1103515245UL + 12345UL;
			b.day = 1 + (s >> 16) % 28;
		}
		if (tqsl_subtractDates(&a, &b, &diff) != 0) {
			printf("%04d-%02d-%02d\t%04d-%02d-%02d\terror\n", a.year, a.month, a.day, b.year, b.month, b.day);
			continue;
		}
		printf("%04d-%02d-%02d\t%04d-%02d-%02d\t%d\n", a.year, a.month, a.day, b.year, b.month, b.day, diff);
	}
	return 0;
}
