package acme

import (
	"os"
	"path/filepath"
	"testing"

	"example.com/acme-bot/internal/config"
	"example.com/acme-bot/internal/store"
)

func newIssuer(t *testing.T, dir string, staging bool) *Issuer {
	t.Helper()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.LetsEncrypt.Staging = staging
	return NewIssuer(cfg, st, nil)
}

// A staging account must never be offered to production: its account URL does
// not exist there.
func TestAccountDirSeparatesStagingFromProduction(t *testing.T) {
	dir := t.TempDir()
	staging := newIssuer(t, dir, true).accountDirFor(true)
	production := newIssuer(t, dir, false).accountDirFor(false)
	if staging == production {
		t.Fatalf("staging and production share %q", staging)
	}
}

// Existing deployments keep their account directly under account/.
func TestAccountDirKeepsLegacyStagingAccount(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "account")
	if err := os.MkdirAll(legacy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, "account.key"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	if got := newIssuer(t, dir, true).accountDirFor(true); got != legacy {
		t.Errorf("staging should reuse %q, got %q", legacy, got)
	}
	// Production must still get its own directory, legacy key or not.
	if got := newIssuer(t, dir, false).accountDirFor(false); got == legacy {
		t.Error("production must not reuse the legacy staging account")
	}
}
