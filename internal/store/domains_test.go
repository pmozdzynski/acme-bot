package store

import "testing"

func TestDomainSetKeyOrderIndependent(t *testing.T) {
	a := DomainSetKey([]string{"Registry.example.com", "gitlab.example.com."})
	b := DomainSetKey([]string{"gitlab.example.com", "registry.example.com"})
	if a == "" || a != b {
		t.Fatalf("got %q vs %q", a, b)
	}
}

func TestDomainSetKeyDifferentSets(t *testing.T) {
	both := DomainSetKey([]string{"gitlab.example.com", "registry.example.com"})
	only := DomainSetKey([]string{"registry.example.com"})
	if both == only {
		t.Fatal("gitlab+registry must not equal registry alone")
	}
}
