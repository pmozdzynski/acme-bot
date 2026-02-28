package notify

import (
	"strconv"
	"time"
)

// ExpiryThresholdDays are the remaining-lifetime milestones that trigger mail.
var ExpiryThresholdDays = []int{13, 7, 1}

// DaysLeft returns whole 24h periods remaining until expires (UTC). Negative if past.
func DaysLeft(expires, now time.Time) int {
	remaining := expires.UTC().Sub(now.UTC())
	return int(remaining / (24 * time.Hour))
}

// NextExpiryThreshold returns the next unsent threshold key ("13"|"7"|"1") that
// applies for daysLeft, preferring larger (earlier) milestones first.
func NextExpiryThreshold(daysLeft int, expirySent map[string]string) (string, bool) {
	if daysLeft < 0 {
		return "", false
	}
	for _, t := range ExpiryThresholdDays {
		if daysLeft > t {
			continue
		}
		key := strconv.Itoa(t)
		if _, ok := expirySent[key]; ok {
			continue
		}
		return key, true
	}
	return "", false
}

// ShouldNotifyFailStreak is true on the 3rd, 6th, 9th, … consecutive failure.
func ShouldNotifyFailStreak(streak int) bool {
	return streak > 0 && streak%3 == 0
}
