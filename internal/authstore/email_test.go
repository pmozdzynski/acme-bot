package authstore

import (
	"testing"
	"time"
)

func TestSaveEmailKeepsToken(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveEmail(EmailConfig{
		Enabled:     true,
		APIURL:      "https://mail-relay.example.com/email",
		From:        DefaultEmailFrom,
		ServerToken: "secret-token",
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveEmail(EmailConfig{
		Enabled:     true,
		APIURL:      "https://mail-relay.example.com/email",
		From:        "acme-bot <noreply@example.com>",
		ServerToken: "", // keep previous
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetEmail()
	if err != nil {
		t.Fatal(err)
	}
	if got.ServerToken != "secret-token" {
		t.Fatalf("token=%q", got.ServerToken)
	}
	if !got.EmailReady() {
		t.Fatal("expected ready")
	}
}

func TestNotifyStateFailStreakAndExpiry(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	n1, err := s.RecordRenewFailure("cert-a")
	if err != nil || n1 != 1 {
		t.Fatalf("n1=%d err=%v", n1, err)
	}
	n2, err := s.RecordRenewFailure("cert-a")
	if err != nil || n2 != 2 {
		t.Fatalf("n2=%d err=%v", n2, err)
	}
	n3, err := s.RecordRenewFailure("cert-a")
	if err != nil || n3 != 3 {
		t.Fatalf("n3=%d err=%v", n3, err)
	}
	if err := s.MarkExpirySent("cert-a", "13", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	st, err := s.GetCertNotifyState("cert-a")
	if err != nil {
		t.Fatal(err)
	}
	if st.FailStreak != 3 || st.ExpirySent["13"] == "" {
		t.Fatalf("%+v", st)
	}
	if err := s.ClearCertNotifyState("cert-a"); err != nil {
		t.Fatal(err)
	}
	st, err = s.GetCertNotifyState("cert-a")
	if err != nil {
		t.Fatal(err)
	}
	if st.FailStreak != 0 || len(st.ExpirySent) != 0 {
		t.Fatalf("cleared=%+v", st)
	}
}
