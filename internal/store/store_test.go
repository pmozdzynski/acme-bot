package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
)

func testRecipient(t *testing.T) string {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient().String()
}

func TestSaveGenerateKey(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Save(SaveRequest{
		Domains:       []string{"portal.svc.example.com"},
		CertPEM:       "cert",
		KeyPEM:        "key",
		NotAfter:      time.Now().Add(time.Hour),
		AgeRecipients: []string{testRecipient(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !c.HasKey || !c.KeySealed {
		t.Error("generate-key order must report has_key + key_sealed")
	}

	got, err := s.Get(c.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyAgePEM == "" || got.KeyPEM != "" || !got.HasKey {
		t.Errorf("key not sealed round-trip: age=%d plain=%q has=%v", len(got.KeyAgePEM), got.KeyPEM, got.HasKey)
	}
}

func TestSaveCSRInStoresNoKey(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Save(SaveRequest{
		Domains:  []string{"portal.svc.example.com"},
		CertPEM:  "cert",
		CSRPEM:   "csr",
		NotAfter: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.HasKey {
		t.Error("CSR-in order must not report has_key")
	}
	if _, err := os.Stat(filepath.Join(dir, "certs", c.ID, "key.pem")); !os.IsNotExist(err) {
		t.Error("key.pem must not be written for a CSR-in order")
	}
	if _, err := os.Stat(filepath.Join(dir, "certs", c.ID, "key.pem.age")); !os.IsNotExist(err) {
		t.Error("key.pem.age must not be written for a CSR-in order")
	}

	got, err := s.Get(c.ID, true)
	if err != nil {
		t.Fatalf("export must work without a key: %v", err)
	}
	if got.KeyPEM != "" || got.KeyAgePEM != "" || got.CSRPEM != "csr" || got.HasKey {
		t.Errorf("unexpected CSR-in round-trip: %+v", got)
	}
}

func TestSetNotes(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Save(SaveRequest{
		Domains:  []string{"notes.example.com"},
		CertPEM:  "cert",
		CSRPEM:   "csr",
		NotAfter: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if c.Notes != "" {
		t.Fatalf("new cert should have empty notes, got %q", c.Notes)
	}
	want := "TICKET-1234\nVendor: ops@example.com"
	if err := s.SetNotes(c.ID, want); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(c.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if got.Notes != want {
		t.Fatalf("notes = %q, want %q", got.Notes, want)
	}
	if err := s.SetNotes(c.ID, "  "); err != nil {
		t.Fatal(err)
	}
	got, err = s.Get(c.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	if got.Notes != "" {
		t.Fatalf("cleared notes = %q, want empty", got.Notes)
	}
	tooLong := strings.Repeat("x", MaxNotesLen+1)
	if err := s.SetNotes(c.ID, tooLong); err == nil {
		t.Fatal("expected error for overlong notes")
	}
}

// Certificates written before CSR-in existed have no has_key in meta.json.
func TestLegacyMetadataInfersKey(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(dir, "certs", "legacy.example.com-old")
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	meta := `{"id":"legacy.example.com-old","domains":["legacy.example.com"],"issued_at":"2026-01-01T00:00:00Z","expires_at":"2026-04-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(base, "meta.json"), []byte(meta), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "cert.pem"), []byte("cert"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "key.pem"), []byte("legacy-plain"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := s.Get("legacy.example.com-old", true)
	if err != nil {
		t.Fatal(err)
	}
	if !got.HasKey {
		t.Error("has_key must be inferred from key.pem for legacy metadata")
	}
	if got.KeySealed || got.KeyPEM != "legacy-plain" {
		t.Errorf("legacy plaintext expected: sealed=%v key=%q", got.KeySealed, got.KeyPEM)
	}
}
