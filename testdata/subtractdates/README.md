# tqsl_subtractDates oracle

`subtractdates.c` prints what TrustedQSL's `tqsl_subtractDates` gives for each
pair of dates it lists, linked against the TrustedQSL 2.8.8 library.
`tqsl-2.8.8.txt` is that output: the first date, the second date and the day
count, separated by tabs. The count is the second date minus the first. The
pairs cover a leap day, century years, a year boundary and equal dates, and 300
more come from a fixed generator. TrustedQSL's renewal check calls the function
with a certificate's expiry date and today's UTC date.

`TestSubtractDatesMatchesTrustedQSL` (`request_test.go`) compares go-gabbi's
`subtractDates` with every line and checks `Certificate.Renewable` against each
count.

Regenerate with the command in the comment at the top of `subtractdates.c`. It
runs in the TrustedQSL 2.8.8 image. Build the program outside the repository and
do not commit it.
