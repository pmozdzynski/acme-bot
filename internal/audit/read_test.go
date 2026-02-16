package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRecentNewestFirstAndFilter(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	l.Log("a", "auth.login", "ui", nil)
	l.Log("a", "cert.issue", "ui", map[string]any{"domains": []string{"x.example"}})
	l.Log("b", "cert.revoke", "ui", map[string]any{"cert_id": "1"})
	l.Log("w", "cert.renew", "worker", map[string]any{"alias": "ABC"})

	got, more, err := l.Recent(10, 0, CertLifecycleActions)
	if err != nil {
		t.Fatal(err)
	}
	if more {
		t.Fatal("unexpected hasMore")
	}
	if len(got) != 3 {
		t.Fatalf("want 3 cert events, got %d", len(got))
	}
	if got[0].Action != "cert.renew" || got[1].Action != "cert.revoke" || got[2].Action != "cert.issue" {
		t.Fatalf("order: %+v %+v %+v", got[0].Action, got[1].Action, got[2].Action)
	}

	page, more, err := l.Recent(1, 0, CertLifecycleActions)
	if err != nil || len(page) != 1 || !more {
		t.Fatalf("page0: len=%d more=%v err=%v", len(page), more, err)
	}
	page2, more2, err := l.Recent(1, 1, CertLifecycleActions)
	if err != nil || len(page2) != 1 || !more2 {
		t.Fatalf("page1: len=%d more=%v err=%v", len(page2), more2, err)
	}
	if page[0].Action == page2[0].Action {
		t.Fatal("pages should differ")
	}
}

func TestRecentMissingFile(t *testing.T) {
	l := &Logger{path: filepath.Join(t.TempDir(), "missing.jsonl")}
	got, more, err := l.Recent(10, 0, nil)
	if err != nil || more || len(got) != 0 {
		t.Fatalf("got=%v more=%v err=%v", got, more, err)
	}
	_ = os.Remove(l.path)
}
