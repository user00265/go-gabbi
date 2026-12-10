// Package service provides a caller-configured HTTP client for the QSL service.
//
// The caller's *http.Client decides TLS verification, proxies, redirects and
// timeouts. This package never retries a request and never relaxes
// verification. TrustedQSL does: when a transfer fails certificate
// verification it turns verification off and retries an upload at once
// (apps/tqsl.cpp:3309-3312). The certificate status lookup turns it off too,
// without a retry (apps/tqsl.cpp:3974-3976). The setting is process-wide
// (apps/tqsl.cpp:165), so every later request in that run is unverified.
package service
