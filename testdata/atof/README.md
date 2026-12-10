# atof oracle

`atof.c` prints what the C library's `atof` returns for each input it lists.
`glibc.txt` is that output. `TestAtofMatchesGlibc` (`config_test.go`) compares
go-gabbi's `atof` with it, bit for bit. TrustedQSL reads FREQ with `atof`.

Regenerate with the commands in the comment at the top of `atof.c`. Build the
program outside the repository and do not commit it.
