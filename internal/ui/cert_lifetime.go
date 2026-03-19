package ui

import (
	"fmt"
	"time"
)

// AWS ACM ACME leaf lifetime (typical product default).
const AWSCertDays = 45

var (
	leCutover64 = time.Date(2027, 2, 10, 0, 0, 0, 0, time.UTC)
	leCutover45 = time.Date(2028, 2, 16, 0, 0, 0, 0, time.UTC)
)

// LetsEncryptCertDays returns the default classic-profile validity length for
// new Let's Encrypt certificates as of now, per LE's published cutover dates:
//   - until 2027-02-10: 90 days
//   - 2027-02-10 .. 2028-02-15: 64 days
//   - from 2028-02-16: 45 days
//
// See https://letsencrypt.org/2026/10/07/64-day-certs and
// https://letsencrypt.org/2025/12/02/from-90-to-45
func LetsEncryptCertDays(now time.Time) int {
	now = now.UTC()
	switch {
	case !now.Before(leCutover45):
		return 45
	case !now.Before(leCutover64):
		return 64
	default:
		return 90
	}
}

// LetsEncryptLifetimeLabel is the Issue UI hover hint for the LE issuer card.
// While a shorter lifetime is scheduled, it includes the cutover date.
func LetsEncryptLifetimeLabel(now time.Time) string {
	now = now.UTC()
	days := LetsEncryptCertDays(now)
	switch {
	case now.Before(leCutover64):
		return fmt.Sprintf("Typically ~%d day certificate lifetime (until %s)", days, leCutover64.Format("2 Jan 2006"))
	case now.Before(leCutover45):
		return fmt.Sprintf("Typically ~%d day certificate lifetime (until %s)", days, leCutover45.Format("2 Jan 2006"))
	default:
		return fmt.Sprintf("Typically ~%d day certificate lifetime", days)
	}
}

// AWSLifetimeLabel is the Issue UI hover hint for the Amazon ACME issuer card.
func AWSLifetimeLabel() string {
	return fmt.Sprintf("Typically ~%d day certificate lifetime", AWSCertDays)
}
