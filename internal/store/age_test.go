package store

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
)

func TestSealRoundTrip(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := NewSealer([]string{id.Recipient().String()})
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := sealer.Seal([]byte("-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(cipher, []byte("-----BEGIN AGE ENCRYPTED FILE-----")) {
		t.Fatalf("expected armored age, got %q", cipher[:min(80, len(cipher))])
	}
	r, err := age.Decrypt(armor.NewReader(bytes.NewReader(cipher)), id)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(plain), "PRIVATE KEY") {
		t.Fatalf("decrypt mismatch: %q", plain)
	}
}

func TestParseAgeRecipientsRejectsGarbage(t *testing.T) {
	if _, err := ParseAgeRecipients([]string{"not-an-age-key"}); err == nil {
		t.Fatal("expected error")
	}
}

func TestResolveAgeRecipientsPrefersOnDemand(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	pub := id.Recipient().String()
	got, err := ResolveAgeRecipients([]string{pub}, []string{"age1invalid"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != pub {
		t.Fatalf("got %v", got)
	}
}

func TestResolveAgeRecipientsRequiresOne(t *testing.T) {
	if got, err := ResolveAgeRecipients(nil, nil); err == nil {
		t.Fatalf("expected error without recipients, got %v", got)
	}
	if eff := EffectiveKeyRecipients(nil); len(eff) != 0 {
		t.Fatalf("effective: %v", eff)
	}
}

func TestSaveSealsKey(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	c, err := s.Save(SaveRequest{
		Domains:       []string{"portal.svc.example.com"},
		CertPEM:       "cert",
		KeyPEM:        "secret-key-material",
		NotAfter:      time.Now().Add(time.Hour),
		AgeRecipients: []string{id.Recipient().String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !c.HasKey || !c.KeySealed {
		t.Fatalf("expected sealed key flags: %+v", c)
	}
	if _, err := os.Stat(filepath.Join(dir, "certs", c.ID, "key.pem")); !os.IsNotExist(err) {
		t.Error("plaintext key.pem must not be written")
	}
	if _, err := os.Stat(filepath.Join(dir, "certs", c.ID, "key.pem.age")); err != nil {
		t.Fatalf("key.pem.age missing: %v", err)
	}
	got, err := s.Get(c.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	if got.KeyPEM != "" || got.KeyAgePEM == "" || !got.KeySealed {
		t.Fatalf("export should be age-only: KeyPEM=%q sealed=%v ageLen=%d", got.KeyPEM, got.KeySealed, len(got.KeyAgePEM))
	}
}

func TestSaveGenerateKeyRequiresRecipients(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Save(SaveRequest{
		Domains:  []string{"portal.svc.example.com"},
		CertPEM:  "cert",
		KeyPEM:   "key",
		NotAfter: time.Now().Add(time.Hour),
	})
	if err == nil {
		t.Fatal("expected error without age recipients")
	}
}
