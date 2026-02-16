package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"time"
)

// Record is one parsed audit.jsonl line for UI / tooling.
type Record struct {
	Time   time.Time
	Actor  string
	Action string
	Via    string
	Fields map[string]any
}

// CertLifecycleActions are the default Events-tab filter (low noise).
var CertLifecycleActions = []string{
	"cert.issue",
	"cert.renew",
	"cert.renew_failed",
	"cert.revoke",
	"cert.delete",
}

// Path returns the JSONL file path (empty if logger is nil).
func (l *Logger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Recent returns up to limit events matching actions (empty = all), newest first,
// skipping offset matching events. hasMore is true if another page may exist.
//
// Reads from the end of audit.jsonl so a large file does not require loading
// the whole history into memory (tails up to maxTailBytes).
func (l *Logger) Recent(limit, offset int, actions []string) (out []Record, hasMore bool, err error) {
	if l == nil {
		return nil, false, nil
	}
	if limit <= 0 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	want := map[string]struct{}{}
	for _, a := range actions {
		a = strings.TrimSpace(a)
		if a != "" {
			want[a] = struct{}{}
		}
	}
	filter := len(want) > 0

	const maxTailBytes = 2 << 20 // 2 MiB is enough for thousands of events
	raw, err := readTail(l.path, maxTailBytes)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}

	lines := bytes.Split(raw, []byte("\n"))
	needed := offset + limit + 1 // +1 to detect hasMore
	var matched []Record
	for i := len(lines) - 1; i >= 0; i-- {
		line := bytes.TrimSpace(lines[i])
		if len(line) == 0 {
			continue
		}
		rec, ok := parseRecord(line)
		if !ok {
			continue
		}
		if filter {
			if _, ok := want[rec.Action]; !ok {
				continue
			}
		}
		matched = append(matched, rec)
		if len(matched) >= needed {
			break
		}
	}
	if offset >= len(matched) {
		return nil, false, nil
	}
	end := offset + limit
	if end > len(matched) {
		end = len(matched)
	}
	out = matched[offset:end]
	hasMore = len(matched) > end
	return out, hasMore, nil
}

func parseRecord(line []byte) (Record, bool) {
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		return Record{}, false
	}
	actor, _ := m["actor"].(string)
	action, _ := m["action"].(string)
	via, _ := m["via"].(string)
	if action == "" {
		return Record{}, false
	}
	var ts time.Time
	if s, ok := m["ts"].(string); ok {
		ts, _ = time.Parse(time.RFC3339, s)
	}
	fields := make(map[string]any, len(m))
	for k, v := range m {
		switch k {
		case "ts", "actor", "action", "via":
			continue
		default:
			fields[k] = v
		}
	}
	return Record{Time: ts, Actor: actor, Action: action, Via: via, Fields: fields}, true
}

func readTail(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := st.Size()
	if size == 0 {
		return nil, nil
	}
	start := int64(0)
	if size > maxBytes {
		start = size - maxBytes
	}
	if _, err := f.Seek(start, 0); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	sc := bufio.NewReader(f)
	// If we started mid-file, drop the first partial line.
	if start > 0 {
		if _, err := sc.ReadBytes('\n'); err != nil {
			return nil, err
		}
	}
	if _, err := buf.ReadFrom(sc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
