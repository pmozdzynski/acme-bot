package acme

import (
	"errors"
	"testing"

	"github.com/go-acme/lego/v4/challenge"
)

type stubProvider struct {
	presentErr error
	cleanupErr error
	presents   int
	cleanups   int
}

func (s *stubProvider) Present(_, _, _ string) error {
	s.presents++
	return s.presentErr
}

func (s *stubProvider) CleanUp(_, _, _ string) error {
	s.cleanups++
	return s.cleanupErr
}

func TestMultiDNSPresentAll(t *testing.T) {
	a, b := &stubProvider{}, &stubProvider{}
	m := &multiDNSProvider{
		providers: []challenge.Provider{a, b},
		targets:   []string{"ns1", "ns2"},
	}
	if err := m.Present("d", "t", "k"); err != nil {
		t.Fatal(err)
	}
	if a.presents != 1 || b.presents != 1 {
		t.Fatalf("presents a=%d b=%d", a.presents, b.presents)
	}
}

func TestMultiDNSPresentRollback(t *testing.T) {
	a, b := &stubProvider{}, &stubProvider{presentErr: errors.New("boom")}
	m := &multiDNSProvider{
		providers: []challenge.Provider{a, b},
		targets:   []string{"ns1", "ns2"},
	}
	if err := m.Present("d", "t", "k"); err == nil {
		t.Fatal("expected error")
	}
	if a.presents != 1 || a.cleanups != 1 {
		t.Fatalf("expected rollback on ns1, presents=%d cleanups=%d", a.presents, a.cleanups)
	}
	if b.presents != 1 || b.cleanups != 0 {
		t.Fatalf("ns2 presents=%d cleanups=%d", b.presents, b.cleanups)
	}
}

func TestMultiDNSCleanUpContinues(t *testing.T) {
	a := &stubProvider{cleanupErr: errors.New("fail-a")}
	b := &stubProvider{}
	m := &multiDNSProvider{
		providers: []challenge.Provider{a, b},
		targets:   []string{"ns1", "ns2"},
	}
	if err := m.CleanUp("d", "t", "k"); err == nil {
		t.Fatal("expected combined error")
	}
	if a.cleanups != 1 || b.cleanups != 1 {
		t.Fatalf("both must be cleaned, a=%d b=%d", a.cleanups, b.cleanups)
	}
}
