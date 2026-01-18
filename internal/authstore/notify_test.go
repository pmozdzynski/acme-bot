package authstore

import (
	"testing"
)

func TestNormalizeNotifyEmails(t *testing.T) {
	got, err := NormalizeNotifyEmails([]string{"  HostMaster@Example.com ", "ops@example.com", "ops@example.com", ""})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "hostmaster@example.com" || got[1] != "ops@example.com" {
		t.Fatalf("got %v", got)
	}
	if _, err := NormalizeNotifyEmails([]string{"not-an-email"}); err == nil {
		t.Fatal("expected invalid email error")
	}
}

func TestSaveZoneNotifyEmails(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveZone(Zone{
		ID: "gitlab", Domains: []string{"gitlab.example.com"},
		NotifyEmails: []string{"Team@example.com", "team@example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	z, err := s.GetZone("gitlab")
	if err != nil {
		t.Fatal(err)
	}
	if len(z.NotifyEmails) != 1 || z.NotifyEmails[0] != "team@example.com" {
		t.Fatalf("%+v", z.NotifyEmails)
	}
}

func TestNotifyEmailsForDomains(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	// No zones → default
	got, err := s.NotifyEmailsForDomains([]string{"alone.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != DefaultNotifyEmail {
		t.Fatalf("no zone: %v", got)
	}

	if err := s.SaveZone(Zone{
		ID: "empty", Domains: []string{"empty.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	got, err = s.NotifyEmailsForDomains([]string{"empty.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != DefaultNotifyEmail {
		t.Fatalf("empty zone emails: %v", got)
	}

	if err := s.SaveZone(Zone{
		ID: "gitlab", Domains: []string{"gitlab.example.com", "registry.example.com"},
		NotifyEmails: []string{"gitlab-ops@example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveZone(Zone{
		ID: "portal", Domains: []string{"*.svc.example.com"},
		NotifyEmails: []string{"svc@example.com", "gitlab-ops@example.com"},
	}); err != nil {
		t.Fatal(err)
	}

	got, err = s.NotifyEmailsForDomains([]string{"gitlab.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "gitlab-ops@example.com" {
		t.Fatalf("gitlab: %v", got)
	}

	got, err = s.NotifyEmailsForDomains([]string{"portal.svc.example.com", "gitlab.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != "gitlab-ops@example.com" || got[1] != "svc@example.com" {
		t.Fatalf("union: %v", got)
	}
}
