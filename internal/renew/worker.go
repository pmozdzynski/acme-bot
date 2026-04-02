package renew

import (
	"context"
	"log"
	"strings"
	"time"

	"example.com/acme-bot/internal/acme"
	"example.com/acme-bot/internal/audit"
	"example.com/acme-bot/internal/authstore"
	"example.com/acme-bot/internal/config"
	"example.com/acme-bot/internal/notify"
	"example.com/acme-bot/internal/store"
)

const actorName = "renew-worker"

// Worker periodically reissues certificates that are within the configured
// renew-before window: generate-key (age-sealed key) and CSR-in (stored CSR
// reused for ObtainForCSR; private key stays with the caller).
type Worker struct {
	cfg    *config.Config
	certs  *store.Store
	auth   *authstore.Store
	issuer *acme.Issuer
	audit  *audit.Logger
	notify *notify.Service
}

func New(cfg *config.Config, certs *store.Store, auth *authstore.Store, issuer *acme.Issuer, al *audit.Logger, n *notify.Service) *Worker {
	return &Worker{cfg: cfg, certs: certs, auth: auth, issuer: issuer, audit: al, notify: n}
}

// Start runs until ctx is cancelled. It ticks on renew.interval from yaml.
func (w *Worker) Start(ctx context.Context) {
	interval := w.cfg.Renew.Interval
	if interval <= 0 {
		interval = time.Hour
	}
	log.Printf("renew worker started (interval=%s yaml_before=%s)", interval, w.cfg.Renew.LetsEncryptBefore)
	w.runOnce(ctx)
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			log.Printf("renew worker stopped")
			return
		case <-t.C:
			w.runOnce(ctx)
		}
	}
}

func (w *Worker) runOnce(ctx context.Context) {
	now := time.Now().UTC()
	if w.notify != nil {
		w.notify.ScanExpiry(ctx, now)
	}

	before, enabled, err := w.auth.EffectiveRenewBefore(w.cfg.Renew.LetsEncryptBefore)
	if err != nil {
		log.Printf("renew: config: %v", err)
		return
	}
	if !enabled {
		return
	}

	due, err := DueCerts(w.certs, before, now)
	if err != nil {
		log.Printf("renew: list due: %v", err)
		return
	}
	if len(due) == 0 {
		return
	}
	log.Printf("renew: %d certificate set(s) due (before=%s)", len(due), before)

	for _, old := range due {
		w.reissue(ctx, old)
	}
}

func (w *Worker) reissue(ctx context.Context, old store.Certificate) {
	log.Printf("renew: reissuing %s domains=%v expires=%s has_key=%v has_csr=%v",
		old.ID, old.Domains, old.ExpiresAt.Format(time.RFC3339), old.HasKey, old.HasCSR)

	full, err := w.certs.Get(old.ID, true)
	if err != nil {
		log.Printf("renew: ERROR load %s: %v", old.ID, err)
		return
	}

	var newCert *store.Certificate
	switch {
	case full.HasKey:
		// Prefer recipients sealed on the original cert; fall back to config
		// store.key_recipients inside Obtain when this slice is empty.
		newCert, err = w.issuer.Obtain(full.CA, full.Domains, full.AgeRecipients, actorName, full.Alias)
	case full.CSRPEM != "":
		parsed, parseErr := acme.ParseCSR(full.CSRPEM)
		if parseErr != nil {
			err = parseErr
			break
		}
		newCert, err = w.issuer.ObtainForCSR(full.CA, parsed, full.CSRPEM, actorName, full.Alias)
	default:
		log.Printf("renew: skip %s: no key and no stored CSR", old.ID)
		return
	}
	if err != nil {
		log.Printf("renew: ERROR obtain %s: %v", old.ID, err)
		if w.audit != nil {
			w.audit.Log(actorName, "cert.renew_failed", "worker", map[string]any{
				"cert_id": old.ID, "domains": old.Domains, "error": err.Error(),
			})
		}
		if w.notify != nil {
			w.notify.NotifyRenewFailed(ctx, *full, err)
		}
		return
	}
	if notes := strings.TrimSpace(full.Notes); notes != "" {
		if err := w.certs.SetNotes(newCert.ID, notes); err != nil {
			log.Printf("renew: WARN issued %s but failed to copy notes from %s: %v", newCert.ID, old.ID, err)
		}
	}
	if w.audit != nil {
		w.audit.Log(actorName, "cert.renew", "worker", map[string]any{
			"cert_id": newCert.ID, "replaced_id": old.ID, "domains": newCert.Domains,
			"expires_at": newCert.ExpiresAt, "has_key": newCert.HasKey, "alias": newCert.Alias,
		})
	}
	if err := w.certs.Delete(old.ID); err != nil {
		log.Printf("renew: WARN issued %s but failed to delete old %s: %v", newCert.ID, old.ID, err)
		// Still notify — new cert exists and should be exported.
	}
	log.Printf("renew: replaced %s -> %s", old.ID, newCert.ID)
	if w.notify != nil {
		w.notify.NotifyRenewed(ctx, old.ID, newCert, "auto-renew", false)
	}
}

// DueCerts returns the latest still-valid renew-capable cert per exact domain
// set when remaining lifetime is <= before. Generate-key (HasKey) and CSR-in
// with stored csr.pem (HasCSR) are included; SkipRenew is excluded.
func DueCerts(certs *store.Store, before time.Duration, now time.Time) ([]store.Certificate, error) {
	list, err := certs.List()
	if err != nil {
		return nil, err
	}
	latest := map[string]store.Certificate{}
	for _, c := range list {
		if c.SkipRenew {
			continue
		}
		if !c.HasKey && !c.HasCSR {
			continue
		}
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
	var due []store.Certificate
	for _, c := range latest {
		remaining := c.ExpiresAt.Sub(now)
		if remaining <= before {
			due = append(due, c)
		}
	}
	return due, nil
}

// DueGenerateKeyCerts is kept for older callers/tests; prefer DueCerts.
func DueGenerateKeyCerts(certs *store.Store, before time.Duration, now time.Time) ([]store.Certificate, error) {
	return DueCerts(certs, before, now)
}
