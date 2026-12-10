// Package gabbi signs QSO records into the GAbbI format that TrustedQSL
// writes into .tq8 files, for upload to ARRL's Logbook of the World.
//
// The package loads callsign certificates, builds certificate requests,
// normalizes typed QSO values against the TrustedQSL configuration, and
// writes signed GAbbI records. A .tq8 file is that text, gzipped. The service
// subpackage provides optional network operations.
//
// # Boundaries
//
// This is a library only. It has no binary and no main package, reads no
// files, makes no network calls, keeps no global state and does no logging.
// Inputs are byte slices or readers; outputs are writers or returned values.
// It signs through a [crypto.Signer], so keys can live in memory, a KMS or an
// HSM, and it never puts key material in an error message.
//
// # Errors
//
// Errors wrap sentinels such as [ErrInvalidQSO] and [ErrDateRange], so check
// them with [errors.Is]. Problems with a single QSO arrive as a [*QSOError],
// which [errors.As] recovers with the QSO index and field name.
//
// # What the calling application does
//
// TrustedQSL's application keeps the configuration, certificates and duplicate
// database on disk and asks the user for what is missing. A library can do
// neither, so the caller does. The library also leaves to the caller some
// checks that TrustedQSL's application and dialogs make:
//
//   - Configuration: fetch, store and refresh the TrustedQSL configuration
//     and pass it to [ParseConfig], whose documentation has the steps. The
//     library embeds none. Custom mode maps go in through [Config.WithModeMap].
//   - Log conversion: turn your log format into [QSO] values and build the
//     [Station] for each QSO, including any MY_* fields. There is no ADIF
//     reader.
//   - Subdivision: ask for the US state, Canadian province, Japanese
//     prefecture or Finnish kunta when the entity needs one.
//     [Config.UnselectedStationFields] lists the missing ones. A station
//     without one still validates and signs.
//   - Grid square: [Config.ValidateStation] checks a grid's form. Whether it
//     fits the station is for the caller to decide.
//   - Credentials: [Sign] uses the first credential in its list that matches
//     the callsign, DXCC entity and QSO date, after leaving out expired and
//     superseded certificates, so order the list. No function except
//     [VerifyChain] checks a certificate chain, and it checks only against
//     roots you pass.
//   - Signing output: when [Report.Commit] is false, discard the output, and
//     roll back the duplicate store if you use one.
//   - Duplicate store: implement [DupeStore], open a transaction before
//     [Sign] and commit it only when [Report.Commit] is true. After
//     [ErrRestart], which [Sign] returns under [All] when it finds a
//     duplicate, call [Sign] again with the same input, so the input must be
//     replayable.
//   - Certificate requests: [BuildRequest] returns the new private key and
//     submits nothing. Keep the key until the certificate arrives, then pass
//     both to [Pair]. TrustedQSL's application makes these checks before it
//     builds a request, and its request function makes none of them: the
//     renewal window ([Certificate.Renewable], [DefaultRenewalWindow]), the
//     stored status and supersession of the old certificate, the 1x1 and
//     portable callsign rules, and overlapping certificates and pending
//     requests. [BuildRequest] lists them.
//   - Renewal warning: requesting a renewal before the certificate expires
//     invalidates it at once. Show [RenewalWarning] before the request is
//     submitted.
//   - Network: the service subpackage uses your *http.Client. TLS policy,
//     proxies, redirects, timeouts, retries and rate limiting are yours;
//     the subpackage never retries a request. service.ReportQuery hides
//     its password when printed, except inside an unexported struct field or
//     through an encoder such as encoding/json, and Client.Confirmations puts
//     it in the request URL. Do not log a ReportQuery in either of those
//     ways, and do not use a RoundTripper that logs request URLs.
//
// # Differences from TrustedQSL
//
// go-gabbi follows TrustedQSL 2.8.8. Its tests compare its output with files
// that TrustedQSL 2.8.7 and 2.8.8 wrote. It differs in the ways below. The
// named identifier's documentation has the detail and the TrustedQSL source
// lines.
//
// Where TrustedQSL cuts a value, ignores a failure or has no defined result,
// go-gabbi refuses the input or gives one defined result:
//
//   - TrustedQSL's white-space strip reads the byte before the buffer for an
//     empty field value. go-gabbi has no such read ([Config.NormalizeQSO]).
//   - NUL bytes in QSO and station text are rejected, since C would cut the
//     string at one ([Config.NormalizeQSO], [Config.ValidateStation]).
//   - A .tq8 ident over 511 bytes is an error where TrustedQSL cuts it
//     ([Ident]).
//   - An email of 129 to 180 bytes is an error where TrustedQSL writes a
//     request whose CSR has no email ([BuildRequest]).
//   - A signer's serial outside a C long is written in full where TrustedQSL
//     writes -1, and the superseded check compares the full serial
//     ([BuildRequest], [Sign]).
//   - A date part outside 32 bits in a certificate is an error where
//     TrustedQSL keeps the low 32 bits ([ParseCertificate]).
//   - A duplicate key, station details or legacy key past TrustedQSL's buffer
//     is cut at 127 or 1023 bytes where its behavior is undefined
//     ([DupeKey], [StationDetails], [LegacyDupeKey]).
//   - A grid list over 27 characters, or a grid longer than the editor's
//     limit, is an error where TrustedQSL cuts it ([Config.ValidateStation]).
//   - The duplicate store: TrustedQSL's delete is invalid SQL and it ignores
//     the failure, so it never replaces a row, and under compliant and all it
//     goes on after a database error. [Sign] deletes and replaces rows, and a
//     store error stops the run under every action ([DupeStore], [Sign]).
//   - Bytes above 0x7F at the end of a PEM line are kept. OpenSSL strips
//     them or not depending on whether char is signed in its build
//     ([ParseTQ6]).
//   - An issuer's attribute names are those of OpenSSL 3.6.5 and of the objects
//     TrustedQSL registers. TrustedQSL prints the names of the OpenSSL it is
//     linked with ([BuildRequest]).
//
// Where go-gabbi chooses differently:
//
//   - A [QSO] holds values and cannot tell a blank field from an absent one,
//     so a value that trims to empty is absent here and set in TrustedQSL. A
//     blank MODE with a SUBMODE is an error where TrustedQSL maps the SUBMODE,
//     and a blank BAND and FREQ is rejected with a different message
//     ([Config.NormalizeQSO]).
//   - A FREQ that is not an ADIF Number is an error where TrustedQSL can sign
//     the raw text ([Config.NormalizeQSO]).
//   - The classic ADIF field length limits apply to every QSO. TrustedQSL
//     applies them in its classic ADIF reader and not in its ADX reader
//     ([Config.NormalizeQSO]).
//   - A station is checked beyond TrustedQSL's library: IOTA needs three
//     digits, a grid is validated and uppercased, a list value must be a
//     configured one, and a callsign must pass the QSO callsign check
//     ([Config.ValidateStation]).
//   - [BuildRequest] checks the field sizes of TrustedQSL's request structure
//     and some checks of its wizard, such as the email form and the DXCC
//     validity dates. It adds its own, such as a renewal's callsign matching
//     its signer's.
//   - A certificate whose QSO date or DXCC value cannot be read is refused at
//     load, where TrustedQSL finds no match when it picks a certificate. A
//     DXCC value needs a digit and must not be negative ([ParseCertificate]).
//   - [ParseTQ6] does not strip a UTF-8 byte order mark at the start of the
//     text or right after the END line of the block before, as OpenSSL does,
//     so it finds no certificate behind one.
//   - [ParseTQ6] returns an error for a root or CA certificate it cannot read
//     where TrustedQSL skips it. [ParseConfig] rejects a missing, digitless or
//     overflowing version attribute.
//   - [VerifyChain] rejects expired certificates unless told otherwise.
//     [VerifyOptions] has the settings that match TrustedQSL.
//   - [Config.WithModeMap] accepts a key equal to a standard mode, where
//     TrustedQSL's application drops it with a warning. [Writer.WriteQSO]
//     writes nothing for a rejected QSO, where TrustedQSL leaves the tCERT and
//     tSTATION in the file.
//   - [Sign] checks every credential before it reads a QSO. It does not check
//     up front that some unexpired, unsuperseded certificate fits the
//     station's callsign and DXCC entity, as the TrustedQSL application does
//     from the command line before it reads the log. Each QSO fails with
//     [ErrCertMismatch] instead.
//   - Input sizes are bounded. A configuration or .tq6 file over 4 MiB or
//     nested over 32 levels is refused ([ParseConfig], [ParseTQ6]). So is an
//     upload or certificate status reply over 1 MiB, where TrustedQSL sets no
//     limit on those replies, and a user activity reply over 64 MiB.
//   - The service subpackage never turns TLS verification off, reports an
//     unknown certificate status word as an error, does not reproduce PCRE2's
//     match limit, and tells the confirmation report from its failure pages by
//     the report's header line (see its documentation).
//
// From being a library, or from the Go libraries it uses:
//
//   - tqsl's exit statuses become errors; [Sign] has the table.
//   - [Certificate.Renewable] and the superseded check in [Sign] see only the
//     certificates you pass.
//   - [LoadPKCS12] cannot detect a private key in a plain key bag, and
//     [ExportPKCS12] writes no friendly name or request attributes.
//   - Go's certificate parser rejects some names OpenSSL reads
//     ([VerifyChain]).
//   - Go's PEM and certificate parsers are stricter than OpenSSL's, so
//     [ParseTQ6] refuses bytes after the certificate inside a PEM block, a
//     line whose first non-blank character is '-' after the data (a BEGIN
//     line there also ends the block), and a non-certificate block whose
//     header has a line without ':'. OpenSSL accepts all three.
package gabbi
