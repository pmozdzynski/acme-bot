package acme

import (
	"testing"

	"example.com/acme-bot/internal/config"
)

func TestCnameFollowResolversPrependsExternal(t *testing.T) {
	i := &Issuer{cfg: &config.Config{}}
	// No auth / no /etc/resolv.conf usable in all environments: with empty
	// external, follow list equals bind.
	bind := []string{"192.0.2.10:53", "192.0.2.11:53"} // TEST-NET-1 placeholders, not real config
	got := i.cnameFollowResolvers(bind)
	if len(got) < len(bind) {
		t.Fatalf("expected at least bind resolvers, got %v", got)
	}
	// Trailing entries must always be the ACME BIND list (external may prepend).
	tail := got[len(got)-len(bind):]
	for j := range bind {
		if tail[j] != bind[j] {
			t.Fatalf("bind tail mismatch: got %v want ...%v", got, bind)
		}
	}
}

func TestTxtVisibleOnAllEmpty(t *testing.T) {
	ok, err := txtVisibleOnAll("_acme-challenge.example.", "x", nil, 0)
	if ok || err == nil {
		t.Fatalf("expected error for empty resolvers, ok=%v err=%v", ok, err)
	}
}
