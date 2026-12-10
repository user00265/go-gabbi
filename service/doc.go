// Package service provides a caller-configured HTTP client for the QSL service.
//
// The caller's *http.Client decides TLS verification, proxies, redirects and
// timeouts. This package never retries a request and never relaxes
// verification. TrustedQSL does: when a transfer fails certificate
// verification it turns verification off and retries an upload at once
// (apps/tqsl.cpp:3309-3312). The certificate status lookup turns it off too,
// without a retry (apps/tqsl.cpp:3974-3976). The setting is process-wide
// (apps/tqsl.cpp:165) and the upload, status lookup, clock check and version
// check read it (apps/tqsl.cpp:3160, 3947, 4310, 4431), so after such a
// failure those later requests in that run are unverified.
package service
