# Regenerates the on-disk seeds of FuzzParseDate, FuzzField and
# FuzzNormalizeQSO, in Go's fuzz corpus format ("go test fuzz v1").
#
# Each seed is a junk or boundary input for one target. The last element of
# each tuple says what the value is meant to provoke and, where a committed
# fixture holds the same input, which one (testdata/tq8/cases/junk.adi, by
# record number). A run leaves each of the three directories holding exactly
# the files named below and writes the same bytes every time.
#
# Run from the repository root:
#   python3 testdata/fuzz/mkseeds_qso.py
import datetime
import os

OUT = "testdata/fuzz"
ESC = {7: "\\a", 8: "\\b", 9: "\\t", 10: "\\n", 11: "\\v", 12: "\\f", 13: "\\r"}


def q(v, quote='"'):
    """Quote v as a Go literal.

    A str is text: printable characters are written as they are, as Go's %q
    does, and ASCII control characters as escapes. Any other non-printable
    character is an error. A bytes value is raw bytes: every byte from 0x80 up
    is written as a \\xNN escape, so it stays one byte that is not valid UTF-8.
    """
    out = []
    for c in (v if isinstance(v, bytes) else [ord(ch) for ch in v]):
        ch = chr(c)
        if ch == quote or ch == "\\":
            out.append("\\" + ch)
        elif c in ESC:
            out.append(ESC[c])
        elif c < 0x20 or c == 0x7F:
            out.append("\\x%02x" % c)
        elif c >= 0x80 and isinstance(v, bytes):
            out.append("\\x%02x" % c)
        elif c >= 0x80 and not ch.isprintable():
            raise ValueError("non-printable text %r: use bytes" % ch)
        else:
            out.append(ch)
    return quote + "".join(out) + quote


def unix(y, m, d, hh=15, mm=30):
    return int((datetime.datetime(y, m, d, hh, mm, tzinfo=datetime.timezone.utc)
                - datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)).total_seconds())


written = {}


def write(target, name, *lines):
    d = os.path.join(OUT, target)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, name), "w", encoding="utf-8", newline="\n") as f:
        f.write("go test fuzz v1\n" + "".join(l + "\n" for l in lines))
    written.setdefault(target, set()).add(name)


def prune():
    for target, names in written.items():
        d = os.path.join(OUT, target)
        for f in os.listdir(d):
            if f not in names:
                os.remove(os.path.join(d, f))


# FuzzParseDate: (name, input, note)
DATES = [
    ("feb29-in-common-year", "2023-02-29", "29 February of a common year: the calendar check"),
    ("year-zero", "0000-01-01", "year 0, below the first year"),
    ("year-10000", "10000-01-01", "five-digit year, above the last year"),
    ("year-1900", "1900-01-01", "old year that is valid; 1900 is not a leap year"),
    ("year-2100", "2100-12-31", "far-future year that is valid"),
    ("month-13", "2021-13-01", "month 13"),
]
for name, v, _ in DATES:
    write("FuzzParseDate", name, "string(%s)" % q(v))

# FuzzField: (name, field name, type byte, value, note). field() copies the
# name, counts the value in bytes and writes the type byte raw when it is
# neither 0 nor a space; an empty value gives a bare "<NAME>".
FIELDS = [
    ("multibyte-value", "CALL", 0, "\u00c4" * 11, "11 two-byte characters: the length prefix counts 22 bytes"),
    ("nul-in-value", "CALL", 0, "W1AW\x00X", "a NUL inside the value is copied and counted"),
    ("eor-in-value", "GRIDSQUARE", 0, "hello<eor>", "a value that holds a record marker"),
    ("gt-in-value", "NOTES", 0, "a>b<c", "'>' and '<' inside the value"),
    ("empty-value-type-s", "NOTES", ord("S"), "", "an empty value: no length, and the type byte is dropped"),
    ("empty-name-empty-value", "", 0, "", "no name and no value"),
    ("colon-in-name", "A:B", 0, "x", "a name with ':' is copied as it is and cannot be read back"),
    ("type-s", "NOTES", ord("S"), "text", "type byte S, which the f.Add seeds do not use"),
    ("type-m-newlines", "NOTES", ord("M"), "line1\r\nline2\n", "type byte M with CR LF and LF in the value"),
    ("type-d", "QSO_DATE", ord("D"), "20261101", "type byte D on a date-like value"),
    ("type-high-byte", "NOTES", 0xFF, "x", "a type byte above 0x7F is written as one raw byte"),
    ("long-value", "NOTES", 0, "x" * 1000, "a four-digit length prefix"),
]
for name, n, t, v, _ in FIELDS:
    tl = "'\\x%02x'" % t if t < 0x20 or t == 0x7F else "'%s'" % chr(t)
    write("FuzzField", name, "string(%s)" % q(n), "byte(%s)" % tl, "string(%s)" % q(v))

# FuzzNormalizeQSO: (name, arguments, note). Unset strings are "". The
# fixture records are in testdata/tq8/cases/junk.adi.
BASE = dict(call="W1AW", band="20M", bandrx="", mode="CW", sub="", freq="14.250", freqrx="", prop="", sat="",
            t=unix(2026, 11, 1), secs=False, skip=False)
Q = [
    # inputs that are expected to be rejected
    ("call-1a", dict(call="1A"), "two-character callsign"),
    ("call-1", dict(call="1"), "one-character callsign"),
    ("call-a1", dict(call="A1"), "letter then digit only"),
    ("call-dash-1", dict(call="W1AW-1"), "'-' in a callsign (junk.adi record 2)"),
    ("call-tab", dict(call="W1\tAW"), "tab inside a callsign"),
    ("call-del", dict(call="W1AW\x7f"), "DEL at the end of a callsign"),
    ("call-high-byte-skipcall", dict(call=b"W1AW\xff", skip=True), "raw byte 0xFF with the callsign check off"),
    ("call-ctl-skipcall", dict(call="W1\x01AW", skip=True), "control byte with the callsign check off"),
    ("call-blank-skipcall", dict(call=" ", skip=True), "blank callsign with the check off"),
    ("call-multibyte", dict(call="\u00c4" * 11), "11 two-byte characters, 22 bytes"),
    ("call-nul", dict(call="W1AW\x00X"), "NUL inside a callsign"),
    ("mode-blank-submode-ft4", dict(mode=" ", sub="FT4"), "blank MODE with a SUBMODE (like junk.adi record 11, MODE empty there)"),
    ("mode-foo", dict(mode="FOO"), "unknown mode (junk.adi record 4)"),
    ("band-freq-blank", dict(band=" ", freq=" "), "blank BAND and FREQ"),
    ("band-99m", dict(band="99M"), "unknown band (junk.adi record 3)"),
    ("freq-zero-no-band", dict(band="", freq="0"), "FREQ 0 with no BAND to infer from"),
    ("freq-dot", dict(freq="."), "FREQ that is only a dot (junk.adi record 5)"),
    ("freq-abc", dict(freq="abc"), "FREQ that is text (junk.adi record 6)"),
    ("freq-minus", dict(freq="-"), "FREQ that is only a sign"),
    ("freq-plus-sign", dict(freq="+14.074"), "FREQ with a leading plus (junk.adi record 7)"),
    ("freq-comma", dict(freq="14,074"), "FREQ with a comma"),
    ("freq-mhz-suffix", dict(freq="14.074MHz"), "FREQ with a unit"),
    ("freq-exponent", dict(freq="1.4e1"), "FREQ with an exponent"),
    ("freq-21-bytes", dict(freq="1" * 21), "FREQ one byte over its 20-byte field"),
    ("prop-sat-no-name", dict(prop="SAT", sat=" "), "PROP_MODE SAT, blank SAT_NAME (like junk.adi record 9, no SAT_NAME there)"),
    ("prop-blank-sat-name", dict(prop=" ", sat="AO-7"), "SAT_NAME with a blank PROP_MODE"),
    ("sat-ao007", dict(prop="SAT", sat="AO-007"), "satellite name with extra zeros (junk.adi record 10)"),
    ("sat-arsene", dict(prop="SAT", sat="Arsene"), "satellite name that is not in the table"),
    ("year-0", dict(t=-62167219200), "QSO date in year 0"),
    ("year-10000", dict(t=253402300800), "QSO date in year 10000"),
    # inputs that are expected to be accepted
    ("year-1900", dict(t=unix(1900, 1, 1)), "old QSO date that is valid"),
    ("year-2100", dict(t=unix(2100, 1, 1)), "far-future QSO date that is valid"),
    ("infer-band-14074", dict(band="", freq="14.074"), "BAND inferred from FREQ"),
    ("infer-band-30m-edge", dict(band="", freq="10.0"), "FREQ at the low edge of 30M"),
    ("infer-band-2190m", dict(band="", freq="0.137"), "FREQ in kHz range, 2190M"),
    ("infer-band-3cm", dict(band="", freq="10000"), "FREQ in the microwave range, 3CM"),
    ("infer-band-submm", dict(band="", freq="300000"), "FREQ above the last band, SUBMM"),
    ("band-freq-mismatch", dict(freq="7.074"), "BAND 20M with a 40M FREQ"),
    ("freq-leading-zero", dict(freq="014.074"), "FREQ with a leading zero"),
    ("freq-two-dots", dict(freq="14.074.5"), "FREQ with two dots"),
    ("band-rx-freq-rx", dict(bandrx="40m", freqrx="14.1"), "BAND_RX with a FREQ_RX outside it"),
    ("infer-band-rx", dict(freqrx="7.1"), "BAND_RX inferred from FREQ_RX"),
    ("mode-usb", dict(mode="usb"), "lowercase mode alias"),
    ("mode-pkt", dict(mode="PKT"), "mode alias that maps to another name"),
    ("mode-cw-submode-bogus", dict(mode="CW", sub="BOGUS"), "valid mode with an unknown submode"),
    ("mode-bogus-submode-ft4", dict(mode="BOGUS", sub="FT4"), "unknown mode with a known submode"),
    ("sat-ao-07", dict(prop="sat", sat="ao-07"), "lowercase PROP_MODE and SAT_NAME: both uppercased, AO-07 mapped to AO-7"),
    ("call-portable-lower", dict(call="w1aw/p"), "lowercase portable callsign"),
    ("call-4y1a", dict(call="4Y1A"), "4Y prefix, with a digit first"),
    ("call-c71a", dict(call="C71A"), "C7 prefix"),
    ("call-a-slash-1", dict(call="A/1"), "one-letter call, slash, one digit"),
    ("ignore-seconds", dict(secs=True, t=unix(2026, 11, 1) + 42), "QSO time with seconds, IgnoreSeconds on"),
    ("call-dash-1-skipcall", dict(call="W1AW-1", skip=True), "'-' in a callsign with the check off"),
]
for name, over, _ in Q:
    a = dict(BASE)
    a.update(over)
    write("FuzzNormalizeQSO", name,
          *["string(%s)" % q(a[k]) for k in ("call", "band", "bandrx", "mode", "sub", "freq", "freqrx", "prop", "sat")],
          "int64(%d)" % a["t"], "bool(%s)" % str(a["secs"]).lower(), "bool(%s)" % str(a["skip"]).lower())

prune()
