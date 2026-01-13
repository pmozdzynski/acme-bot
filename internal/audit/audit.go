package audit

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Logger writes structured audit events to process logs and an append-only
// JSONL file under the data directory (audit.jsonl).
type Logger struct {
	path string
	mu   sync.Mutex
}

func New(dataDir string) (*Logger, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	return &Logger{path: filepath.Join(dataDir, "audit.jsonl")}, nil
}

// Event is one auditable action. Extra keys go in Fields.
type Event struct {
	Time   time.Time      `json:"ts"`
	Actor  string         `json:"actor"`
	Action string         `json:"action"`
	Via    string         `json:"via,omitempty"` // ui | api
	Fields map[string]any `json:"-"`
}

// ClientIP returns the requester address, preferring X-Forwarded-For / X-Real-IP
// when present (reverse proxy), otherwise RemoteAddr host.
func ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		if ip := strings.TrimSpace(parts[0]); ip != "" {
			return ip
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		return xri
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

// LogHTTP is Log with the client IP taken from the HTTP request.
func (l *Logger) LogHTTP(r *http.Request, actor, action, via string, fields map[string]any) {
	if fields == nil {
		fields = map[string]any{}
	} else {
		cp := make(map[string]any, len(fields)+1)
		for k, v := range fields {
			cp[k] = v
		}
		fields = cp
	}
	if ip := ClientIP(r); ip != "" {
		fields["ip"] = ip
	}
	l.Log(actor, action, via, fields)
}

func (l *Logger) Log(actor, action, via string, fields map[string]any) {
	if l == nil {
		return
	}
	if actor == "" {
		actor = "unknown"
	}
	ev := map[string]any{
		"ts":     time.Now().UTC().Format(time.RFC3339),
		"actor":  actor,
		"action": action,
	}
	if via != "" {
		ev["via"] = via
	}
	for k, v := range fields {
		if k == "ts" || k == "actor" || k == "action" || k == "via" {
			continue
		}
		ev[k] = v
	}
	b, err := json.Marshal(ev)
	if err != nil {
		log.Printf("AUDIT marshal error: %v", err)
		return
	}
	line := string(b)
	log.Printf("AUDIT %s", line)

	l.mu.Lock()
	defer l.mu.Unlock()
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("AUDIT file open error: %v", err)
		return
	}
	defer f.Close()
	if _, err := fmt.Fprintln(f, line); err != nil {
		log.Printf("AUDIT file write error: %v", err)
	}
}
