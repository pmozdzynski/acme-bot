package notify

import (
	"testing"
	"time"
)

func TestDaysLeft(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	expires := now.Add(13*24*time.Hour + 2*time.Hour)
	if got := DaysLeft(expires, now); got != 13 {
		t.Fatalf("DaysLeft=%d want 13", got)
	}
	if got := DaysLeft(now.Add(23*time.Hour), now); got != 0 {
		t.Fatalf("DaysLeft=%d want 0", got)
	}
}

func TestNextExpiryThresholdOrderAndDedupe(t *testing.T) {
	sent := map[string]string{}
	th, ok := NextExpiryThreshold(10, sent)
	if !ok || th != "13" {
		t.Fatalf("got %q %v want 13", th, ok)
	}
	sent["13"] = time.Now().Format(time.RFC3339)
	th, ok = NextExpiryThreshold(10, sent)
	if ok {
		t.Fatalf("unexpected threshold %q after 13 sent", th)
	}

	th, ok = NextExpiryThreshold(5, sent)
	if !ok || th != "7" {
		t.Fatalf("got %q %v want 7", th, ok)
	}
	sent["7"] = time.Now().Format(time.RFC3339)

	th, ok = NextExpiryThreshold(1, sent)
	if !ok || th != "1" {
		t.Fatalf("got %q %v want 1", th, ok)
	}
	sent["1"] = time.Now().Format(time.RFC3339)
	th, ok = NextExpiryThreshold(0, sent)
	if ok {
		t.Fatalf("unexpected resend %q", th)
	}
}

func TestNextExpiryThresholdPast(t *testing.T) {
	if _, ok := NextExpiryThreshold(-1, nil); ok {
		t.Fatal("expired cert should not notify")
	}
}

func TestShouldNotifyFailStreak(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want bool
	}{
		{0, false}, {1, false}, {2, false}, {3, true}, {4, false}, {6, true}, {9, true},
	} {
		if got := ShouldNotifyFailStreak(tc.n); got != tc.want {
			t.Fatalf("streak %d: got %v want %v", tc.n, got, tc.want)
		}
	}
}
