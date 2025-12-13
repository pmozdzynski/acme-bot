package dnsutil

import "testing"

func TestChallengeCNAME(t *testing.T) {
	n, tgt := ChallengeCNAME("foo.example.com", "example.com", "acme.example.com")
	if n != "_acme-challenge.foo.example.com" || tgt != "foo.acme.example.com" {
		t.Fatalf("got %s -> %s", n, tgt)
	}
	n, tgt = ChallengeCNAME("*.foo.example.com", "example.com", "acme.example.com")
	if n != "_acme-challenge.foo.example.com" || tgt != "foo.acme.example.com" {
		t.Fatalf("wildcard got %s -> %s", n, tgt)
	}
	n, tgt = ChallengeCNAME("example.com", "example.com", "acme.example.com")
	if n != "_acme-challenge.example.com" || tgt != "apex.acme.example.com" {
		t.Fatalf("apex got %s -> %s", n, tgt)
	}
	n, tgt = ChallengeCNAME("portal.svc.example.com", "example.com", "acme.example.com")
	if n != "_acme-challenge.portal.svc.example.com" || tgt != "portal.svc.acme.example.com" {
		t.Fatalf("svc got %s -> %s", n, tgt)
	}
}
