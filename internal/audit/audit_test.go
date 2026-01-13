package audit

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestLoggerWritesJSONL(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	l.Log("admin", "cert.issue", "ui", map[string]any{"cert_id": "x", "domains": []string{"a.example"}})
	b, err := os.ReadFile(dir + "/audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(b))
	if !strings.Contains(line, `"actor":"admin"`) || !strings.Contains(line, `"action":"cert.issue"`) {
		t.Fatalf("unexpected line: %s", line)
	}
}

func TestClientIPPrefersForwarded(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "10.0.0.1:1234"
	r.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.2")
	if got := ClientIP(r); got != "203.0.113.9" {
		t.Fatalf("got %q", got)
	}
}

func TestLogHTTPIncludesIP(t *testing.T) {
	dir := t.TempDir()
	l, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/v1/certs", nil)
	r.RemoteAddr = "198.51.100.20:44321"
	l.LogHTTP(r, "ci-gitlab", "cert.issue", "api", map[string]any{"cert_id": "x"})
	b, err := os.ReadFile(dir + "/audit.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	line := strings.TrimSpace(string(b))
	if !strings.Contains(line, `"ip":"198.51.100.20"`) {
		t.Fatalf("missing ip: %s", line)
	}
}
