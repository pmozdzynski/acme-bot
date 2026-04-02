package renew

import (
	"testing"
	"time"

	"example.com/acme-bot/internal/authstore"
	"example.com/acme-bot/internal/store"
	"filippo.io/age"
)

func TestDueCertsIncludesCSRIn(t *testing.T) {
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	rec := []string{id.Recipient().String()}
	now := time.Now().UTC()

	soon, err := st.Save(store.SaveRequest{
		Domains: []string{"a.example.com"}, CertPEM: "c", KeyPEM: "k",
		NotAfter: now.Add(10 * 24 * time.Hour), AgeRecipients: rec, RequestedBy: "u",
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = st.Save(store.SaveRequest{
		Domains: []string{"b.example.com"}, CertPEM: "c", KeyPEM: "k",
		NotAfter: now.Add(60 * 24 * time.Hour), AgeRecipients: rec,
	})
	if err != nil {
		t.Fatal(err)
	}
	csrDue, err := st.Save(store.SaveRequest{
		Domains: []string{"c.example.com"}, CertPEM: "c", CSRPEM: "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n",
		NotAfter: now.Add(5 * 24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}

	due, err := DueCerts(st, 30*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 2 {
		t.Fatalf("due=%+v want generate-key + csr-in", due)
	}
	seen := map[string]bool{}
	for _, c := range due {
		seen[c.ID] = true
	}
	if !seen[soon.ID] || !seen[csrDue.ID] {
		t.Fatalf("due ids=%v want %s and %s", seen, soon.ID, csrDue.ID)
	}

	got, err := st.Get(csrDue.ID, false)
	if err != nil || !got.HasCSR {
		t.Fatalf("HasCSR: %+v err=%v", got, err)
	}

	if err := st.SetSkipRenew(soon.ID, true); err != nil {
		t.Fatal(err)
	}
	due, err = DueCerts(st, 30*24*time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(due) != 1 || due[0].ID != csrDue.ID {
		t.Fatalf("after skip: %+v", due)
	}
}

func TestParseRenewBefore(t *testing.T) {
	d, err := authstore.ParseRenewBefore("30d")
	if err != nil || d != 30*24*time.Hour {
		t.Fatalf("30d: %v %v", d, err)
	}
	d, err = authstore.ParseRenewBefore("720h")
	if err != nil || d != 720*time.Hour {
		t.Fatalf("720h: %v %v", d, err)
	}
}
