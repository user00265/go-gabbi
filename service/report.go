package service

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ReportQuery selects confirmation records. Dates and times are formatted in UTC.
// Printing a ReportQuery, a pointer to one, or a struct that holds one in an
// exported field, slice or map does not show the password. Inside an unexported
// field of another struct fmt prints the fields itself, password included, and
// an encoder that reads fields by reflection, such as encoding/json, does too.
type ReportQuery struct {
	Login, Password                        string
	QSLOnly                                *bool
	QSLSince, QSORxSince                   time.Time
	OwnCall, Callsign, Mode, Band          string
	DXCC                                   int
	StartDate, EndDate, StartTime, EndTime time.Time
	MyDetail, QSLDetail, WithOwn           bool
}

// Format writes the query with the password replaced by REDACTED, for every
// verb and flag: GoString for %#v and String for the rest. fmt calls it only
// when it can reach the value; see ReportQuery.
func (q ReportQuery) Format(f fmt.State, verb rune) {
	if verb == 'v' && f.Flag('#') {
		_, _ = io.WriteString(f, q.GoString())
		return
	}
	_, _ = io.WriteString(f, q.String())
}

// String returns the query with the password replaced by REDACTED.
func (q ReportQuery) String() string {
	type plain ReportQuery
	q.Password = "REDACTED"
	return fmt.Sprintf("%+v", plain(q))
}

// GoString returns the query in Go syntax with the password replaced by
// REDACTED.
func (q ReportQuery) GoString() string {
	type plain ReportQuery
	q.Password = "REDACTED"
	return "service.ReportQuery" + strings.TrimPrefix(fmt.Sprintf("%#v", plain(q)), "service.plain")
}

// Confirmations returns the unparsed report stream. The caller must close it.
// The service takes the login and password in the URL query, so a RoundTripper
// that logs request URLs logs the password, and the base URL should use HTTPS.
// The report is recognized by the header line and the two failure pages by
// their text, which is how Wavelog does it (application/controllers/Lotw.php:762,
// 771, 776); TrustedQSL tells them apart differently (apps/tqsl.cpp:4732-4748).
// Its Referer is limited to the configured origin. A caller's redirect policy
// or transport can change headers, and redirect destinations can contain
// credentials supplied by the server.
func (c *Client) Confirmations(ctx context.Context, q ReportQuery) (io.ReadCloser, error) {
	v := url.Values{"login": {q.Login}, "password": {q.Password}, "qso_query": {"1"}}
	if q.QSLOnly != nil {
		if *q.QSLOnly {
			v.Set("qso_qsl", "yes")
		} else {
			v.Set("qso_qsl", "no")
		}
	}
	for k, s := range map[string]string{"qso_owncall": q.OwnCall, "qso_callsign": q.Callsign, "qso_mode": q.Mode, "qso_band": q.Band} {
		if s != "" {
			v.Set(k, s)
		}
	}
	if q.DXCC != 0 {
		v.Set("qso_dxcc", strconv.Itoa(q.DXCC))
	}
	for _, d := range []struct {
		k, layout string
		t         time.Time
	}{{"qso_qslsince", "2006-01-02 15:04:05", q.QSLSince}, {"qso_qsorxsince", "2006-01-02 15:04:05", q.QSORxSince}, {"qso_startdate", "2006-01-02", q.StartDate}, {"qso_enddate", "2006-01-02", q.EndDate}, {"qso_starttime", "15:04:05", q.StartTime}, {"qso_endtime", "15:04:05", q.EndTime}} {
		if !d.t.IsZero() {
			v.Set(d.k, d.t.UTC().Format(d.layout))
		}
	}
	for k, b := range map[string]bool{"qso_mydetail": q.MyDetail, "qso_qsldetail": q.QSLDetail, "qso_withown": q.WithOwn} {
		if b {
			v.Set(k, "yes")
		}
	}
	req, err := c.request(ctx, http.MethodGet, "/lotwuser/lotwreport.adi", v, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Referer", req.URL.Scheme+"://"+req.URL.Host+"/")
	resp, err := c.do(req, "confirmations")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, ErrUnexpectedResponse
	}
	reader := bufio.NewReader(resp.Body)
	const prefix = "ARRL Logbook of the World Status Report"
	p, err := reader.Peek(len(prefix))
	if err == nil && string(p) == prefix {
		return &reportBody{reader: reader, body: resp.Body, ctx: ctx}, nil
	}
	if err != nil && !errors.Is(err, io.EOF) {
		_ = resp.Body.Close()
		return nil, transportError(ctx, "confirmations response", err)
	}
	b, readErr := io.ReadAll(io.LimitReader(reader, 6000))
	_ = resp.Body.Close()
	if readErr != nil {
		return nil, transportError(ctx, "confirmations response", readErr)
	}
	if strings.Contains(string(b), "Username/password incorrect</I>") {
		return nil, ErrBadLogin
	}
	if strings.Contains(string(b), "Page Request Limit!</B>") {
		return nil, ErrRateLimited
	}
	return nil, ErrUnexpectedResponse
}

type reportBody struct {
	reader io.Reader
	body   io.Closer
	ctx    context.Context
}

func (r *reportBody) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if err != nil && err != io.EOF {
		return n, transportError(r.ctx, "confirmations response", err)
	}
	return n, err
}
func (r *reportBody) Close() error {
	if err := r.body.Close(); err != nil {
		return transportError(r.ctx, "confirmations response", err)
	}
	return nil
}
