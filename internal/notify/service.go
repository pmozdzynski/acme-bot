package notify

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"example.com/acme-bot/internal/audit"
	"example.com/acme-bot/internal/authstore"
	"example.com/acme-bot/internal/store"
)

// Service sends certificate lifecycle emails via an HTTP mail relay.
type Service struct {
	auth  *authstore.Store
	certs *store.Store
	audit *audit.Logger
	relay *RelayClient
}

func New(auth *authstore.Store, certs *store.Store, al *audit.Logger) *Service {
	return &Service{auth: auth, certs: certs, audit: al, relay: &RelayClient{}}
}

// ScanExpiry sends at most one pending 13/7/1-day warning per latest cert set.
// Runs even when auto-renew is disabled.
func (s *Service) ScanExpiry(ctx context.Context, now time.Time) {
	if s == nil || s.auth == nil || s.certs == nil {
		return
	}
	cfg, err := s.auth.GetEmail()
	if err != nil || !cfg.EmailReady() {
		return
	}
	list, err := s.certs.List()
	if err != nil {
		log.Printf("notify: list certs: %v", err)
		return
	}
	latest := map[string]store.Certificate{}
	for _, c := range list {
		if !c.ExpiresAt.After(now) {
			continue
		}
		key := store.DomainSetKey(c.Domains)
		if key == "" {
			continue
		}
		prev, ok := latest[key]
		if !ok || c.ExpiresAt.After(prev.ExpiresAt) || (c.ExpiresAt.Equal(prev.ExpiresAt) && c.IssuedAt.After(prev.IssuedAt)) {
			latest[key] = c
		}
	}
	for _, c := range latest {
		s.maybeExpiry(ctx, cfg, c, now)
	}
}

func (s *Service) maybeExpiry(ctx context.Context, cfg authstore.EmailConfig, c store.Certificate, now time.Time) {
	st, err := s.auth.GetCertNotifyState(c.ID)
	if err != nil {
		log.Printf("notify: state %s: %v", c.ID, err)
		return
	}
	days := DaysLeft(c.ExpiresAt, now)
	th, ok := NextExpiryThreshold(days, st.ExpirySent)
	if !ok {
		return
	}
	to, err := s.recipients(c.Domains)
	if err != nil {
		log.Printf("notify: recipients %s: %v", c.ID, err)
		return
	}
	subject, body := expiryMessage(c, th, cfg.PublicBaseURL)
	if err := s.send(ctx, cfg, to, subject, body, "notify.expiry", map[string]any{
		"cert_id": c.ID, "domains": c.Domains, "threshold_days": th, "expires_at": c.ExpiresAt,
	}); err != nil {
		log.Printf("notify: expiry %s: %v", c.ID, err)
		return
	}
	if err := s.auth.MarkExpirySent(c.ID, th, now); err != nil {
		log.Printf("notify: mark expiry %s: %v", c.ID, err)
	}
}

// NotifyRenewed emails contacts after a successful renew/reissue.
// csrRotated is true when a new CSR replaced the stored one (keypair change).
func (s *Service) NotifyRenewed(ctx context.Context, oldID string, newCert *store.Certificate, via string, csrRotated bool) {
	if s == nil || newCert == nil {
		return
	}
	_ = s.auth.ClearCertNotifyState(oldID)
	cfg, err := s.auth.GetEmail()
	if err != nil || !cfg.EmailReady() {
		return
	}
	to, err := s.recipients(newCert.Domains)
	if err != nil {
		log.Printf("notify: recipients renewed %s: %v", newCert.ID, err)
		return
	}
	subject, body := renewedMessage(*newCert, via, cfg.PublicBaseURL, csrRotated)
	if err := s.send(ctx, cfg, to, subject, body, "notify.renewed", map[string]any{
		"cert_id": newCert.ID, "replaced_id": oldID, "domains": newCert.Domains,
		"expires_at": newCert.ExpiresAt, "via": via, "csr_rotated": csrRotated,
	}); err != nil {
		log.Printf("notify: renewed %s: %v", newCert.ID, err)
	}
}

// NotifyRenewFailed bumps the failure streak and emails on every 3rd failure.
func (s *Service) NotifyRenewFailed(ctx context.Context, c store.Certificate, obtainErr error) {
	if s == nil {
		return
	}
	streak, err := s.auth.RecordRenewFailure(c.ID)
	if err != nil {
		log.Printf("notify: fail streak %s: %v", c.ID, err)
		return
	}
	if !ShouldNotifyFailStreak(streak) {
		return
	}
	cfg, err := s.auth.GetEmail()
	if err != nil || !cfg.EmailReady() {
		return
	}
	to, err := s.recipients(c.Domains)
	if err != nil {
		log.Printf("notify: recipients fail %s: %v", c.ID, err)
		return
	}
	errText := ""
	if obtainErr != nil {
		errText = obtainErr.Error()
	}
	subject, body := failureMessage(c, streak, errText, cfg.PublicBaseURL)
	if err := s.send(ctx, cfg, to, subject, body, "notify.renew_failed", map[string]any{
		"cert_id": c.ID, "domains": c.Domains, "fail_streak": streak, "error": errText,
	}); err != nil {
		log.Printf("notify: renew_failed mail %s: %v", c.ID, err)
		return
	}
	_ = s.auth.MarkFailNotified(c.ID, time.Now().UTC())
}

// SendTest sends a one-off test message to the given address.
func (s *Service) SendTest(ctx context.Context, to string) error {
	if s == nil {
		return fmt.Errorf("notifier unavailable")
	}
	cfg, err := s.auth.GetEmail()
	if err != nil {
		return err
	}
	if !cfg.EmailReady() {
		return fmt.Errorf("enable notifications and set a server token first")
	}
	to = strings.TrimSpace(to)
	if to == "" {
		return fmt.Errorf("test recipient required")
	}
	subject := "[acme-bot] notification test"
	body := "This is a test message from acme-bot via the mail relay.\n\nIf you received this, email notifications are configured correctly.\n"
	return s.send(ctx, cfg, []string{to}, subject, body, "notify.test", map[string]any{"to": to})
}

func (s *Service) recipients(domains []string) ([]string, error) {
	emails, err := s.auth.NotifyEmailsForDomains(domains)
	if err != nil {
		return nil, err
	}
	if len(emails) == 0 {
		return []string{authstore.DefaultNotifyEmail}, nil
	}
	return emails, nil
}

func (s *Service) send(ctx context.Context, cfg authstore.EmailConfig, to []string, subject, body, action string, meta map[string]any) error {
	err := s.relay.Send(ctx, cfg.APIURL, cfg.ServerToken, cfg.From, to, subject, body)
	if s.audit != nil {
		payload := map[string]any{"to": to, "subject": subject}
		for k, v := range meta {
			payload[k] = v
		}
		if err != nil {
			payload["error"] = err.Error()
			s.audit.Log("acme-bot", action+".failed", "notify", payload)
		} else {
			s.audit.Log("acme-bot", action, "notify", payload)
		}
	}
	return err
}

func primaryDomain(domains []string) string {
	if len(domains) == 0 {
		return "(unknown)"
	}
	return domains[0]
}

func certURL(base, id string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	path := "/ui/certs/" + id
	if base == "" {
		return path
	}
	return base + path
}

func expiryMessage(c store.Certificate, threshold, publicBase string) (string, string) {
	dom := primaryDomain(c.Domains)
	subject := fmt.Sprintf("[acme-bot] certificate expires in %sd: %s", threshold, dom)
	renew := "auto-reissue enabled (unless globally disabled)"
	if c.SkipRenew {
		renew = "auto-reissue disabled for this certificate (Skip renew)"
	}
	body := fmt.Sprintf(`A certificate managed by acme-bot is approaching expiry.

Domains: %s
Alias: %s
Cert ID: %s
Expires: %s (UTC)
Renew setting: %s
UI: %s

Please ensure the renewed certificate is exported and deployed, or renew/re-issue from the UI.
Notify contacts come from Certificate access allowlists.
`,
		strings.Join(c.Domains, ", "),
		c.Alias,
		c.ID,
		c.ExpiresAt.UTC().Format(time.RFC3339),
		renew,
		certURL(publicBase, c.ID),
	)
	return subject, body
}

func renewedMessage(c store.Certificate, via, publicBase string, csrRotated bool) (string, string) {
	dom := primaryDomain(c.Domains)
	subject := fmt.Sprintf("[acme-bot] certificate renewed: %s", dom)
	mode := "CSR-in (same keypair; reused stored CSR)"
	if c.HasKey {
		mode = "generate-key (new age-sealed private key — export and redeploy key + fullchain)"
	} else if csrRotated {
		mode = "CSR-in (new CSR submitted; keypair rotated — deploy matching private key + fullchain)"
	}
	if via == "" {
		via = "renew"
	}
	body := fmt.Sprintf(`A certificate was renewed in acme-bot. Download/export the latest PEMs before deploying.

Domains: %s
Alias: %s
New cert ID: %s
New expiry: %s (UTC)
Mode: %s
Via: %s
UI / export: %s

The previous local record was removed. Export from the UI (or API) and update your deployment.
`,
		strings.Join(c.Domains, ", "),
		c.Alias,
		c.ID,
		c.ExpiresAt.UTC().Format(time.RFC3339),
		mode,
		via,
		certURL(publicBase, c.ID),
	)
	return subject, body
}

func failureMessage(c store.Certificate, streak int, errText, publicBase string) (string, string) {
	dom := primaryDomain(c.Domains)
	subject := fmt.Sprintf("[acme-bot] certificate renew failed (attempt %d): %s", streak, dom)
	if errText == "" {
		errText = "(no error detail)"
	}
	body := fmt.Sprintf(`Automatic certificate renewal failed in acme-bot.

Domains: %s
Alias: %s
Cert ID: %s
Expires: %s (UTC)
Consecutive failures: %d
Error: %s
UI: %s

The renew worker retries about once per hour while the cert is inside the renew-before window.
You are notified on every 3rd consecutive failure.
`,
		strings.Join(c.Domains, ", "),
		c.Alias,
		c.ID,
		c.ExpiresAt.UTC().Format(time.RFC3339),
		streak,
		errText,
		certURL(publicBase, c.ID),
	)
	return subject, body
}
