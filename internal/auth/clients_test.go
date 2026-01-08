package auth

import "testing"

func TestMatchDomainList(t *testing.T) {
	patterns := []string{"portal.svc.example.com", "*.svc.example.com"}
	cases := []struct {
		name string
		ok   bool
	}{
		{"portal.svc.example.com", true},
		{"foo.svc.example.com", true},
		{"a.b.svc.example.com", true},
		{"svc.example.com", true},
		{"PORTAL.SVC.EXAMPLE.COM.", true},
		{"example.com", false},
		{"evil.com", false},
		{"svc.example.com.evil.com", false},
	}
	for _, tc := range cases {
		if got := MatchDomainList(patterns, tc.name); got != tc.ok {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.ok)
		}
	}
	if !MatchDomainList([]string{"*"}, "anything.example") {
		t.Fatal("* should match")
	}
}

func TestExactGrantDoesNotAuthoriseWildcard(t *testing.T) {
	exact := []string{"portal.svc.example.com"}
	if MatchDomainList(exact, "*.portal.svc.example.com") {
		t.Error("exact-name grant must not authorise a wildcard certificate")
	}
	if MatchDomainList(exact, "*.svc.example.com") {
		t.Error("exact-name grant must not authorise a parent wildcard")
	}
}

func TestWildcardGrantAuthorisesWildcard(t *testing.T) {
	wild := []string{"*.svc.example.com"}
	for _, name := range []string{"*.svc.example.com", "*.foo.svc.example.com"} {
		if !MatchDomainList(wild, name) {
			t.Errorf("%s: wildcard grant should cover it", name)
		}
	}
	if MatchDomainList(wild, "*.example.com") {
		t.Error("wildcard grant must not escape its base domain")
	}
}
