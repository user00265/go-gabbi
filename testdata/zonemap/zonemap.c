/*
 * Prints what splitting a zonemap with strtok_r and reading each part with
 * sscanf("%d:%d") leaves in the two variables, as TrustedQSL's zone check does
 * (location.cpp:1698, 1700, 1713). For each map below the output is the
 * map's bytes in hex, a tab, then one "itu:cq" pair per part, separated by
 * spaces. The pair is the state of the variables after that part, so a part that sscanf
 * reads only partly shows the value the previous part left. A value that no
 * part has assigned yet prints as "?". Both variables start at INT_MIN, which
 * no listed map assigns, so "?" is visible; TrustedQSL starts them
 * uninitialized, and its first read of an unassigned one is undefined. The
 * empty map is not listed, because the check returns before it parses one
 * (location.cpp:1692-1694). The output is committed as glibc.txt and read by
 * TestZonemapMatchesGlibc.
 *
 * Regenerate (header line first, then the program's output):
 *   gcc -O0 -o /tmp/zonemap-oracle zonemap.c
 *   { echo "# glibc $(ldd --version | head -1 | awk '{print $NF}'), $(gcc --version | head -1)"
 *     /tmp/zonemap-oracle; } > glibc.txt
 *
 * Inputs are C string literals; an embedded NUL cannot be listed.
 */
#include <limits.h>
#include <locale.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *inputs[] = {
	"08:05",
	"08:05,07:04",
	"08:05,",
	",08:05",
	",",
	",,",
	"08:05, 07:04",
	"08:05,,07:04",
	"x",
	"08-05",
	"08:",
	":05",
	"8",
	"8:5:3",
	"8:5abc",
	" 8: 5",
	"8 :5",
	"8: 5",
	"+8:+5",
	"-8:-5",
	"+:5",
	"8:+",
	"8:-",
	"0x10:5",
	"08:05,x",
	"x,08:05",
	"08:05,9",
	"08:05,:7",
	"1:2,3",
	"1:2,:4,5:",
	"1:2,x,3:4",
	"\t8:5",
	"\n8:5",
	"8:\t5",
	"00:00",
	"40:21",
	"03:04,04:04",
	"  ",
	" ,8:5",
	"8:5 ,9:6",
	"007:0004",
	"1.5:2",
	"1:2.5",
	"4294967297:1",
	"99999999999:1",
	"-99999999999:1",
	"1:99999999999",
	"2147483647:2147483649",
	"99999999999999999999:1",
	"-99999999999999999999:1",
	"-2147483647:1",
};

static void show(int v)
{
	if (v == INT_MIN)
		putchar('?');
	else
		printf("%d", v);
}

int main(void)
{
	setlocale(LC_ALL, "C");
	for (size_t i = 0; i < sizeof inputs / sizeof inputs[0]; i++) {
		const char *in = inputs[i];
		for (const char *p = in; *p; p++)
			printf("%02x", (unsigned char)*p);
		putchar('\t');
		char *copy = strdup(in);
		char *state = NULL;
		int itu = INT_MIN, cq = INT_MIN;
		int first = 1;
		for (char *part = strtok_r(copy, ",", &state); part; part = strtok_r(NULL, ",", &state)) {
			sscanf(part, "%d:%d", &itu, &cq);
			if (!first)
				putchar(' ');
			first = 0;
			show(itu);
			putchar(':');
			show(cq);
		}
		putchar('\n');
		free(copy);
	}
	return 0;
}
