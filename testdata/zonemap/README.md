# zonemap oracle

`zonemap.c` prints what the C library leaves in the ITU and CQ variables after
each part of a zonemap, splitting with `strtok_r` and reading with
`sscanf("%d:%d")`, which is how TrustedQSL's zone check reads a map. A value no
part has set prints as `?`. `glibc.txt` is that output. `TestZonemapMatchesGlibc`
(`config_test.go`) compares go-gabbi's `scanZonemap` with it.

Regenerate with the commands in the comment at the top of `zonemap.c`. Build the
program outside the repository and do not commit it.
