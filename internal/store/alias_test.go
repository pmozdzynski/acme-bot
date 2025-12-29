package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestShortAliasAllocated(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Save(SaveRequest{
		Domains:       []string{"app.example.com"},
		CertPEM:       "cert",
		KeyPEM:        "key",
		IssuerPEM:     "issuer",
		NotAfter:      time.Now().UTC().Add(48 * time.Hour),
		AgeRecipients: []string{testRecipient(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !IsShortAlias(c.Alias) {
		t.Fatalf("alias=%q", c.Alias)
	}
	got, err := s.Resolve(c.Alias, false)
	if err != nil || got.ID != c.ID {
		t.Fatalf("resolve: %+v err=%v", got, err)
	}
}

func TestResolveByAliasAfterReissue(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	old, err := s.Save(SaveRequest{
		Domains:       []string{"app.example.com"},
		CertPEM:       "cert-old",
		KeyPEM:        "key-old",
		IssuerPEM:     "issuer",
		NotAfter:      time.Now().UTC().Add(48 * time.Hour),
		AgeRecipients: []string{testRecipient(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	newer, err := s.Save(SaveRequest{
		Domains:       []string{"app.example.com"},
		CertPEM:       "cert-new",
		KeyPEM:        "key-new",
		IssuerPEM:     "issuer",
		NotAfter:      time.Now().UTC().Add(90 * 24 * time.Hour),
		AgeRecipients: []string{testRecipient(t)},
		Alias:         old.Alias,
	})
	if err != nil {
		t.Fatal(err)
	}
	if newer.Alias != old.Alias {
		t.Fatalf("alias not reused: %q vs %q", newer.Alias, old.Alias)
	}
	if err := s.Delete(old.ID); err != nil {
		t.Fatal(err)
	}
	got, err := s.Resolve(old.Alias, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != newer.ID || got.CertPEM != "cert-new" {
		t.Fatalf("resolve: id=%s cert=%q", got.ID, got.CertPEM)
	}
}

func TestBackfillShortAliasOnLoad(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Save(SaveRequest{
		Domains:       []string{"legacy.example.com"},
		CertPEM:       "cert",
		KeyPEM:        "key",
		IssuerPEM:     "issuer",
		NotAfter:      time.Now().UTC().Add(48 * time.Hour),
		AgeRecipients: []string{testRecipient(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	metaPath := filepath.Join(dir, "certs", c.ID, "meta.json")
	meta := metaFile{
		ID: c.ID, Alias: "legacy.example.com", Domains: c.Domains,
		IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt, HasKey: true, KeySealed: true,
	}
	mb, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(metaPath, mb, 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := s.Get(c.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if !IsShortAlias(got.Alias) {
		t.Fatalf("backfill alias=%q", got.Alias)
	}
	again, err := s.Get(c.ID, false)
	if err != nil || again.Alias != got.Alias {
		t.Fatalf("alias should stick: %q vs %q err=%v", again.Alias, got.Alias, err)
	}
}
