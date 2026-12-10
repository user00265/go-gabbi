# tqsl_initDate oracle

`initdate.c` prints what TrustedQSL's own `tqsl_initDate` gives for each input
it lists, linked against the TrustedQSL 2.8.8 library. `tqsl-2.8.8.txt` is that
output: the input's bytes in hex, a tab, then the date as `YYYY-MM-DD` or
`error`. TrustedQSL reads a certificate's QSO date extensions with this
function. `TestInitDateMatchesTrustedQSL` (`date_test.go`) compares go-gabbi's
`initDate` with every line. The rows where TrustedQSL accepts a date part that
does not fit a C `int`, after keeping its low 32 bits, are listed in
`initDateDifferences`: go-gabbi rejects them.

Regenerate with the command in the comment at the top of `initdate.c`. It runs
in the TrustedQSL 2.8.8 image. Build the program outside the repository and do
not commit it.
