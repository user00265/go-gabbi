# Fuzz seeds

Go runs every file under `testdata/fuzz/<FuzzName>/` as a test case during
`go test`, and the fuzzer starts from them.

- `FuzzParseConfig`, `FuzzParseTQ6`, `FuzzBuildRequest` and
  `FuzzValidateStation`: hand-made or cut from test data. `mkseeds.py` writes
  the `FuzzParseConfig` ones from `testdata/config-11.34.tq6`.
- `FuzzParseDate`, `FuzzField` and `FuzzNormalizeQSO`: `mkseeds_qso.py` writes
  them and leaves each of the three directories holding exactly its files. Each
  seed is a junk or boundary input, such as a callsign of one digit or a FREQ
  with an exponent. The last element of each tuple in the script says what it
  is meant to provoke, and names the record of
  `testdata/tq8/cases/junk.adi` where that fixture holds the same input. A
  second run writes the same bytes.
- `FuzzLoadPKCS12` has no files on purpose. Its seeds are built at run time
  with throwaway keys, because a corpus file would be a committed private key.
