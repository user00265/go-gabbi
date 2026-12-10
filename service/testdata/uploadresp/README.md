# TrustedQSL reply-pattern oracle

`oracle.c` runs TrustedQSL's five reply patterns through PCRE2 the way
wxWidgets 3.2 does and prints what each gives for every body in `bodies.txt`.
The patterns are the upload status, upload message, `\n +` and certificate
request patterns of `apps/tqsl.cpp:3249-3252` and `apps/tqsl_prefs.h:71-73`,
and the certificate status pattern of `apps/tqsl_prefs.h:81`.

It uses `libpcre2-32` with `PCRE2_UTF | PCRE2_ALT_BSUX | PCRE2_DOTALL`, the
options of wxWidgets 3.2's `wx_regcomp` when `wxRE_NEWLINE` is not set. The
Debian wxWidgets package stores strings as `wchar_t` and links that library.
Each body goes through `wxString::FromAscii(c_str())`: the text ends at the
first NUL byte and each byte becomes the code point of the same value. The
program mirrors `Trim` and the `Replace` loop of `wxRegEx`. wxWidgets'
metasyntax conversion does not change any of the five patterns.

`bodies.txt` is the list of bodies, shared with
`TestParseResponsesMatchTrustedQSL` in `service/response_test.go`, which runs
go-gabbi's parsers on each body and compares. `pcre2.txt` is the output. Its
first line names the library versions. Each following line is the body's
label, a step and a result; the step names are listed at the top of
`oracle.c`. A result `error:-47` is PCRE2's match limit: `wxRegEx::Matches`
reports no match for it.

The 32-bit PCRE2 functions are declared in `oracle.c` from `pcre2.h` 10.49,
because the image has the runtime library and no header. Regenerate with the
command in the comment at the top of `oracle.c`. It runs in the TrustedQSL
2.8.7 image, which has `libpcre2-32` and wxWidgets 3.2.12. Build the program
outside the repository and do not commit it.

No row is skipped. The one row where go-gabbi differs from the oracle on
purpose is listed in `differencesFromTrustedQSL` with both results and the
reason.
