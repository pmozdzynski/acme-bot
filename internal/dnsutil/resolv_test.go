package dnsutil

import "testing"

func TestInParentZone(t *testing.T) {
	if !InParentZone("gitlab.example.com", "example.com") {
		t.Fatal("expected under parent")
	}
	if InParentZone("anyurl.org", "example.com") {
		t.Fatal("external must not match")
	}
	if InParentZone("evilexample.com", "example.com") {
		t.Fatal("suffix trap")
	}
	// ACME zone apex / children are "under" zone_acme (skip CNAME pre-check).
	if !InParentZone("acme.example.com", "acme.example.com") {
		t.Fatal("acme apex should match zone_acme")
	}
	if !InParentZone("foo.acme.example.com", "acme.example.com") {
		t.Fatal("name under zone_acme should match")
	}
	if InParentZone("foo.example.com", "acme.example.com") {
		t.Fatal("sibling under parent must not match zone_acme")
	}
}
