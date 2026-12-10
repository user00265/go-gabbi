package service

import "errors"

var (
	// ErrRejected means the service refused an upload.
	ErrRejected = errors.New("upload rejected")
	// ErrUnexpectedResponse means the reply did not have the expected shape:
	// a missing status marker, an unknown certificate status word or an HTTP
	// error status where the reply is checked.
	ErrUnexpectedResponse = errors.New("unexpected response")
	// ErrBadLogin means the service refused the login and password.
	ErrBadLogin = errors.New("bad login")
	// ErrRateLimited means the service refused the request for its rate limit.
	ErrRateLimited = errors.New("rate limited")
	// ErrTransport means the request could not be sent or the reply read.
	ErrTransport = errors.New("transport error")
	// ErrNoClient means the Client has no HTTP client.
	ErrNoClient = errors.New("HTTP client required")
	// ErrInvalidUpload means Upload was given a kind other than LogUpload or
	// RequestUpload. No request was made.
	ErrInvalidUpload = errors.New("invalid upload")
)

// RejectedError describes an upload rejected by the service. Message is the
// service's message, trimmed, with the spaces after each newline removed. It
// is empty when the reply has none.
type RejectedError struct{ Message string }

// Error returns a safe description of the rejection.
func (e *RejectedError) Error() string { return ErrRejected.Error() }

// Unwrap identifies the rejection.
func (e *RejectedError) Unwrap() error { return ErrRejected }
