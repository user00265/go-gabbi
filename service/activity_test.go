package service

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestParseActivityTolerates covers the two things go-gabbi accepts beyond
// the documented rows, "callsign,YYYY-MM-DD,HH:MM:SS" separated by line feeds
// (https://lotw.arrl.org/lotw-help/developer-query-lotw-users/): a UTF-8 byte
// order mark before the first row, and spaces around a field. TrustedQSL does
// not read this file, so no TrustedQSL line applies. Any other malformed row
// still fails the whole parse and returns no rows.
func TestParseActivityTolerates(t *testing.T) {
	first := time.Date(2024, 2, 3, 4, 5, 6, 0, time.UTC)
	second := time.Date(2024, 2, 4, 5, 6, 7, 0, time.UTC)
	both := []UserActivity{{"K1ABC", first}, {"K2XYZ", second}}
	for _, tc := range []struct {
		name string
		body string
		want []UserActivity
		line string
	}{
		{"documented rows", "K1ABC,2024-02-03,04:05:06\nK2XYZ,2024-02-04,05:06:07\n", both, ""},
		{"empty file", "", nil, ""},
		{"no final newline", "K1ABC,2024-02-03,04:05:06", []UserActivity{{"K1ABC", first}}, ""},
		{"CRLF line ends", "K1ABC,2024-02-03,04:05:06\r\nK2XYZ,2024-02-04,05:06:07\r\n", both, ""},
		{"byte order mark", "\xef\xbb\xbfK1ABC,2024-02-03,04:05:06\nK2XYZ,2024-02-04,05:06:07\n", both, ""},
		{"byte order mark only", "\xef\xbb\xbf", nil, ""},
		{"spaces around fields", " K1ABC , 2024-02-03 , 04:05:06 \nK2XYZ,2024-02-04,05:06:07 \n", both, ""},
		{"byte order mark and spaces", "\xef\xbb\xbf K1ABC,2024-02-03,04:05:06 \n", []UserActivity{{"K1ABC", first}}, ""},
		{"callsign of spaces", "   ,2024-02-03,04:05:06\n", nil, "line 1"},
		{"empty callsign", ",2024-02-03,04:05:06\n", nil, "line 1"},
		{"bad date", "K1ABC,2024-13-03,04:05:06\n", nil, "line 1"},
		{"hour 24", "K1ABC,2024-02-03,24:00:00\n", nil, "line 1"},
		{"two columns", "K1ABC,2024-02-03\n", nil, "line 1"},
		{"four columns", "K1ABC,2024-02-03,04:05:06,x\n", nil, "line 1"},
		{"header row", "callsign,date,time\n", nil, "line 1"},
		{"stray quote", "K1\"ABC,2024-02-03,04:05:06\n", nil, "line 1"},
		{"bad second row", "K1ABC,2024-02-03,04:05:06\nK2XYZ,bad,05:06:07\n", nil, "line 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseActivity(strings.NewReader(tc.body))
			if tc.line != "" {
				if !errors.Is(err, ErrUnexpectedResponse) || !strings.Contains(err.Error(), tc.line) {
					t.Fatalf("error %v, want ErrUnexpectedResponse at %s", err, tc.line)
				}
				if len(got) != 0 {
					t.Errorf("rows %v with an error", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("rows %v, want %v", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("row %d: %v, want %v", i, got[i], tc.want[i])
				}
			}
		})
	}
}
