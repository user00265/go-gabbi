package service

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Activity holds the service's user activity or an unchanged indication.
type Activity struct {
	NotModified bool
	Users       []UserActivity
}

// UserActivity is a callsign and its most recent upload time.
type UserActivity struct {
	Callsign   string
	LastUpload time.Time
}

// UserActivity retrieves activity updated since the supplied time. The format
// is described at https://lotw.arrl.org/lotw-help/developer-query-lotw-users/.
// The reply is read up to 64 MiB; a longer one is an error. Upload and
// CertStatus read up to 1 MiB, and Confirmations returns the stream unread.
func (c *Client) UserActivity(ctx context.Context, since time.Time) (Activity, error) {
	req, err := c.request(ctx, http.MethodGet, "/lotw-user-activity.csv", nil, nil)
	if err != nil {
		return Activity{}, err
	}
	if !since.IsZero() {
		req.Header.Set("If-Modified-Since", since.UTC().Format(http.TimeFormat))
	}
	resp, err := c.do(req, "user activity")
	if err != nil {
		return Activity{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotModified {
		return Activity{NotModified: true}, nil
	}
	if resp.StatusCode != http.StatusOK {
		return Activity{}, ErrUnexpectedResponse
	}
	limited := &io.LimitedReader{R: resp.Body, N: 64<<20 + 1}
	users, err := parseActivity(limited)
	if err != nil {
		if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return Activity{}, transportError(ctx, "user activity", err)
		}
		return Activity{}, err
	}
	if limited.N == 0 {
		return Activity{}, ErrUnexpectedResponse
	}
	return Activity{Users: users}, nil
}

// parseActivity reads the rows "callsign,YYYY-MM-DD,HH:MM:SS" of
// https://lotw.arrl.org/lotw-help/developer-query-lotw-users/. It drops a UTF-8
// byte order mark before the first row and trims spaces around each field;
// these two tolerances are go-gabbi's own. Any other malformed row fails the
// whole parse and no rows are returned.
func parseActivity(input io.Reader) ([]UserActivity, error) {
	buffered := bufio.NewReader(input)
	if p, err := buffered.Peek(3); err == nil && string(p) == "\xef\xbb\xbf" {
		_, _ = buffered.Discard(3)
	}
	r := csv.NewReader(buffered)
	r.FieldsPerRecord = 3
	var users []UserActivity
	for {
		row, err := r.Read()
		if errors.Is(err, io.EOF) {
			return users, nil
		}
		if err != nil {
			if errors.Is(err, context.Canceled) {
				return nil, context.Canceled
			}
			if errors.Is(err, context.DeadlineExceeded) {
				return nil, context.DeadlineExceeded
			}
			var pe *csv.ParseError
			if !errors.As(err, &pe) {
				return nil, fmt.Errorf("activity response: %w", ErrTransport)
			}
			return nil, fmt.Errorf("activity line %d: %w", pe.Line, ErrUnexpectedResponse)
		}
		line, _ := r.FieldPos(0)
		for i := range row {
			row[i] = strings.Trim(row[i], " ")
		}
		date, err := time.Parse("2006-01-02 15:04:05", row[1]+" "+row[2])
		if err != nil || row[0] == "" {
			return nil, fmt.Errorf("activity line %d: %w", line, ErrUnexpectedResponse)
		}
		users = append(users, UserActivity{Callsign: row[0], LastUpload: date})
	}
}
