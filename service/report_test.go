package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestReportQueryStringRedactsPassword checks that no formatting verb prints
// the password of a ReportQuery, as a value, through a pointer or inside
// another struct, and that the rest of the query stays visible.
func TestReportQueryStringRedactsPassword(t *testing.T) {
	const secret = "s3cr3t-p4ss"
	yes := true
	q := ReportQuery{Login: "tester", Password: secret, QSLOnly: &yes, Callsign: "K1ABC", DXCC: 291,
		StartDate: time.Date(2024, 2, 3, 0, 0, 0, 0, time.UTC)}
	type wrapper struct {
		Query  ReportQuery
		Nested *ReportQuery
	}
	for _, tc := range []struct {
		name string
		arg  any
	}{
		{"value", q},
		{"pointer", &q},
		{"in a struct", wrapper{q, &q}},
		{"in a slice", []ReportQuery{q}},
		{"in a map", map[string]ReportQuery{"q": q}},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%10v", "%-8s", "%#x"} {
			t.Run(tc.name+" "+verb, func(t *testing.T) {
				got := fmt.Sprintf(verb, tc.arg)
				if strings.Contains(got, secret) {
					t.Fatalf("%s prints the password: %s", verb, got)
				}
				if tc.name == "value" || tc.name == "pointer" {
					if verb != "%x" && verb != "%#x" && !strings.Contains(got, "REDACTED") {
						t.Errorf("%s does not say REDACTED: %s", verb, got)
					}
				}
			})
		}
	}
	for _, s := range []string{q.String(), q.GoString()} {
		if !strings.Contains(s, "REDACTED") || strings.Contains(s, secret) {
			t.Errorf("not redacted: %s", s)
		}
		for _, field := range []string{"tester", "K1ABC", "291"} {
			if !strings.Contains(s, field) {
				t.Errorf("%q missing from %s", field, s)
			}
		}
	}
	if q.Password != secret {
		t.Error("String changed the query")
	}
}

// TestErrorsDoNotCarryCredentials checks that no error returned from the
// request paths holds the password or the query string, whatever the HTTP
// client returns: the *url.Error a client wraps around a failure carries the
// full URL.
func TestErrorsDoNotCarryCredentials(t *testing.T) {
	const secret = "s3cr3t-p4ss"
	leaky := func(err error) *http.Client {
		return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return nil, &url.Error{Op: "Get", URL: r.URL.String(), Err: err}
		})}
	}
	for _, tc := range []struct {
		name  string
		cause error
	}{
		{"plain", errors.New("connection refused")},
		{"deadline", context.DeadlineExceeded},
		{"canceled", context.Canceled},
		{"redirect policy", fmt.Errorf("stopped after redirect to https://x/?password=%s", secret)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Client{HTTP: leaky(tc.cause), BaseURL: "https://example.invalid"}
			_, err := c.Confirmations(context.Background(), ReportQuery{Login: "tester", Password: secret})
			if err == nil {
				t.Fatal("no error")
			}
			for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
				got := fmt.Sprintf(verb, err)
				for _, leak := range []string{secret, "password=", "login=", "example.invalid"} {
					if strings.Contains(got, leak) {
						t.Errorf("%s of the error holds %q: %s", verb, leak, got)
					}
				}
			}
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				t.Errorf("error wraps a *url.Error: %v", err)
			}
		})
	}
}

// TestReportQueryInStructFields pins what fmt can and cannot reach. fmt calls
// Format only on a value it can get at through exported fields, slice elements,
// map values and pointers. A ReportQuery value inside an unexported field is
// printed field by field, password included. Go has no way to change that, and
// the godoc of ReportQuery says so; the rows that expect the password exist so
// that the godoc and the behavior stay in step, and are not a bug to fix.
func TestReportQueryInStructFields(t *testing.T) {
	const secret = "s3cr3t-p4ss"
	q := ReportQuery{Login: "tester", Password: secret}
	type exported struct{ Query ReportQuery }
	type exportedPointer struct{ Query *ReportQuery }
	type unexportedPointer struct{ query *ReportQuery }
	type unexportedValue struct{ query ReportQuery }
	for _, tc := range []struct {
		name  string
		arg   any
		leaks bool
	}{
		{"exported field", exported{q}, false},
		{"pointer to a struct with an exported field", &exported{q}, false},
		{"exported pointer field", exportedPointer{&q}, false},
		{"unexported pointer field", unexportedPointer{&q}, false},
		{"unexported value field", unexportedValue{q}, true},
		{"unexported value field behind a pointer", &unexportedValue{q}, true},
		{"unexported value field in a slice", []unexportedValue{{q}}, true},
	} {
		for _, verb := range []string{"%v", "%+v", "%#v"} {
			t.Run(tc.name+" "+verb, func(t *testing.T) {
				got := fmt.Sprintf(verb, tc.arg)
				if has := strings.Contains(got, secret); has != tc.leaks {
					t.Fatalf("%s password shown = %v, want %v: %s", verb, has, tc.leaks, got)
				}
			})
		}
	}
}
