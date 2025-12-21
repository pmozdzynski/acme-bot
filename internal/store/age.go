package store

import (
	"bytes"
	"fmt"
	"strings"

	"filippo.io/age"
	"filippo.io/age/armor"
)

// Sealer encrypts to age recipients. It intentionally holds no identity:
// this process cannot read back what it writes.
type Sealer struct {
	recipients []age.Recipient
	lines      []string
}

// ParseAgeRecipients validates and normalizes age1… public keys.
func ParseAgeRecipients(lines []string) ([]string, error) {
	var out []string
	seen := map[string]struct{}{}
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if _, err := age.ParseX25519Recipient(l); err != nil {
			return nil, fmt.Errorf("invalid age recipient %q: %w", l, err)
		}
		if _, ok := seen[l]; ok {
			continue
		}
		seen[l] = struct{}{}
		out = append(out, l)
	}
	return out, nil
}

// NewSealer builds a write-only age sealer from age1… recipient lines.
func NewSealer(lines []string) (*Sealer, error) {
	norm, err := ParseAgeRecipients(lines)
	if err != nil {
		return nil, err
	}
	if len(norm) == 0 {
		return nil, fmt.Errorf("at least one age recipient is required")
	}
	rs := make([]age.Recipient, 0, len(norm))
	for _, l := range norm {
		r, err := age.ParseX25519Recipient(l)
		if err != nil {
			return nil, err
		}
		rs = append(rs, r)
	}
	return &Sealer{recipients: rs, lines: norm}, nil
}

// Recipients returns the normalized age1… lines this sealer encrypts to.
func (s *Sealer) Recipients() []string {
	return append([]string(nil), s.lines...)
}

// Seal returns an ASCII-armored age ciphertext of plain.
func (s *Sealer) Seal(plain []byte) ([]byte, error) {
	if s == nil || len(s.recipients) == 0 {
		return nil, fmt.Errorf("sealer has no recipients")
	}
	var buf bytes.Buffer
	a := armor.NewWriter(&buf)
	w, err := age.Encrypt(a, s.recipients...)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := a.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ResolveAgeRecipients picks on-demand request recipients when set, otherwise
// the configured defaults. Generate-key orders need at least one; there is no
// built-in fallback, so a key is never sealed to someone else's identity.
func ResolveAgeRecipients(onDemand, defaults []string) ([]string, error) {
	if len(trimNonEmpty(onDemand)) > 0 {
		return ParseAgeRecipients(onDemand)
	}
	if len(trimNonEmpty(defaults)) > 0 {
		return ParseAgeRecipients(defaults)
	}
	return nil, fmt.Errorf("no age recipients: set store.key_recipients in config or pass age_recipients")
}

// EffectiveKeyRecipients returns the non-empty config recipients (for UI prefills).
func EffectiveKeyRecipients(defaults []string) []string {
	return trimNonEmpty(defaults)
}

func trimNonEmpty(in []string) []string {
	var out []string
	for _, s := range in {
		if strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

// SplitRecipientLines splits a textarea / multi-line string into recipient lines.
func SplitRecipientLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}
