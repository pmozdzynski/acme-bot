package ui

import (
	"strings"
	"testing"
	"time"
)

func TestLetsEncryptCertDaysSchedule(t *testing.T) {
	cases := []struct {
		when time.Time
		want int
	}{
		{time.Date(2026, 10, 21, 12, 0, 0, 0, time.UTC), 90},
		{time.Date(2027, 2, 9, 23, 59, 0, 0, time.UTC), 90},
		{time.Date(2027, 2, 10, 0, 0, 0, 0, time.UTC), 64},
		{time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC), 64},
		{time.Date(2028, 2, 15, 23, 0, 0, 0, time.UTC), 64},
		{time.Date(2028, 2, 16, 0, 0, 0, 0, time.UTC), 45},
		{time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC), 45},
	}
	for _, tc := range cases {
		if got := LetsEncryptCertDays(tc.when); got != tc.want {
			t.Errorf("%s: got %d want %d", tc.when.Format(time.RFC3339), got, tc.want)
		}
	}
}

func TestLetsEncryptLifetimeLabelUntil(t *testing.T) {
	cases := []struct {
		when        time.Time
		wantDays    string
		wantUntil   string
		wantNoUntil bool
	}{
		{time.Date(2026, 10, 21, 0, 0, 0, 0, time.UTC), "~90 day", "until 10 Feb 2027", false},
		{time.Date(2027, 2, 9, 0, 0, 0, 0, time.UTC), "~90 day", "until 10 Feb 2027", false},
		{time.Date(2027, 2, 10, 0, 0, 0, 0, time.UTC), "~64 day", "until 16 Feb 2028", false},
		{time.Date(2028, 2, 15, 0, 0, 0, 0, time.UTC), "~64 day", "until 16 Feb 2028", false},
		{time.Date(2028, 2, 16, 0, 0, 0, 0, time.UTC), "~45 day", "", true},
	}
	for _, tc := range cases {
		got := LetsEncryptLifetimeLabel(tc.when)
		if !strings.Contains(got, tc.wantDays) {
			t.Errorf("%s: %q missing %q", tc.when.Format("2006-01-02"), got, tc.wantDays)
		}
		if tc.wantNoUntil {
			if strings.Contains(got, "until ") {
				t.Errorf("%s: %q should not include until", tc.when.Format("2006-01-02"), got)
			}
			continue
		}
		if !strings.Contains(got, tc.wantUntil) {
			t.Errorf("%s: %q missing %q", tc.when.Format("2006-01-02"), got, tc.wantUntil)
		}
	}
}
