package api

import (
	"testing"

	"example.com/acme-bot/internal/store"
)

func TestCompareDomainsAccepts(t *testing.T) {
	if msg := compareDomains(
		[]string{"Portal.SVC.example.com", "svc.example.com"},
		[]string{"portal.svc.example.com", "svc.example.com"},
	); msg != "" {
		t.Errorf("case and order must not matter: %s", msg)
	}
}

func TestCompareDomainsRejectsExtraClaim(t *testing.T) {
	if msg := compareDomains(
		[]string{"portal.svc.example.com", "evil.example.com"},
		[]string{"portal.svc.example.com"},
	); msg == "" {
		t.Error("a name absent from the csr must be rejected")
	}
}

func TestCompareDomainsRejectsMissingClaim(t *testing.T) {
	if msg := compareDomains(
		[]string{"portal.svc.example.com"},
		[]string{"portal.svc.example.com", "svc.example.com"},
	); msg == "" {
		t.Error("count mismatch must be rejected")
	}
}

func TestReissueCSRRequiresSameDomainSet(t *testing.T) {
	existing := []string{"portal.svc.example.com", "svc.example.com"}
	same := []string{"SVC.example.com", "portal.svc.example.com"}
	different := []string{"portal.svc.example.com"}
	if store.DomainSetKey(same) != store.DomainSetKey(existing) {
		t.Fatal("same name set (order/case) must match for CSR replace")
	}
	if store.DomainSetKey(different) == store.DomainSetKey(existing) {
		t.Fatal("subset of names must not match existing cert domain set")
	}
}
