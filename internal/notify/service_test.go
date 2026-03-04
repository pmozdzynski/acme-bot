package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"example.com/acme-bot/internal/authstore"
	"example.com/acme-bot/internal/store"
	"filippo.io/age"
)

func TestServiceExpiryAndFailStreak(t *testing.T) {
	var sends atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sends.Add(1)
		b, _ := io.ReadAll(r.Body)
		var req emailRequest
		_ = json.Unmarshal(b, &req)
		_ = json.NewEncoder(w).Encode(emailResponse{ErrorCode: 0, Message: "OK"})
	}))
	defer srv.Close()

	dir := t.TempDir()
	as, err := authstore.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := as.SaveEmail(authstore.EmailConfig{
		Enabled: true, APIURL: srv.URL, From: authstore.DefaultEmailFrom, ServerToken: "t",
	}); err != nil {
		t.Fatal(err)
	}
	if err := as.SaveZone(authstore.Zone{
		ID: "z", Label: "z", Domains: []string{"example.com"},
		NotifyEmails: []string{"ops@example.com"},
	}); err != nil {
		t.Fatal(err)
	}

	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	cert, err := st.Save(store.SaveRequest{
		Domains: []string{"app.example.com"}, CertPEM: "c", KeyPEM: "k",
		NotAfter: now.Add(10 * 24 * time.Hour), AgeRecipients: []string{id.Recipient().String()},
	})
	if err != nil {
		t.Fatal(err)
	}

	svc := New(as, st, nil)
	svc.relay = &RelayClient{HTTP: srv.Client()}

	svc.ScanExpiry(context.Background(), now)
	if sends.Load() != 1 {
		t.Fatalf("expiry sends=%d want 1", sends.Load())
	}
	svc.ScanExpiry(context.Background(), now)
	if sends.Load() != 1 {
		t.Fatalf("dedupe failed sends=%d", sends.Load())
	}

	full, err := st.Get(cert.ID, false)
	if err != nil {
		t.Fatal(err)
	}
	svc.NotifyRenewFailed(context.Background(), *full, errString("boom"))
	svc.NotifyRenewFailed(context.Background(), *full, errString("boom"))
	if sends.Load() != 1 {
		t.Fatalf("no mail before 3rd fail: %d", sends.Load())
	}
	svc.NotifyRenewFailed(context.Background(), *full, errString("boom"))
	if sends.Load() != 2 {
		t.Fatalf("3rd fail should notify: %d", sends.Load())
	}

	svc.NotifyRenewed(context.Background(), cert.ID, cert, "auto-renew", false)
	if sends.Load() != 3 {
		t.Fatalf("renewed: %d", sends.Load())
	}
	cleared, err := as.GetCertNotifyState(cert.ID)
	if err != nil {
		t.Fatal(err)
	}
	// NotifyRenewed clears state for the replaced (old) id.
	if cleared.FailStreak != 0 || len(cleared.ExpirySent) != 0 {
		t.Fatalf("expected cleared state %+v", cleared)
	}
}

func TestRenewedMessageCSRModes(t *testing.T) {
	c := store.Certificate{
		ID: "id1", Alias: "ABCDEFG", Domains: []string{"app.example.com"},
		ExpiresAt: time.Date(2027, 3, 15, 0, 0, 0, 0, time.UTC),
		HasKey:    false,
	}
	_, bodyReuse := renewedMessage(c, "manual-reissue", "https://acme.example", false)
	if !strings.Contains(bodyReuse, "Mode: CSR-in (same keypair; reused stored CSR)") {
		t.Fatalf("reuse wording missing:\n%s", bodyReuse)
	}
	_, bodyNew := renewedMessage(c, "manual-reissue", "https://acme.example", true)
	if !strings.Contains(bodyNew, "Mode: CSR-in (new CSR submitted; keypair rotated") {
		t.Fatalf("new CSR wording missing:\n%s", bodyNew)
	}
	c.HasKey = true
	_, bodyKey := renewedMessage(c, "auto-renew", "https://acme.example", true)
	if !strings.Contains(bodyKey, "Mode: generate-key") {
		t.Fatalf("generate-key wording missing:\n%s", bodyKey)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
