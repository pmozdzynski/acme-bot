package store

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Certificate struct {
	ID        string    `json:"id"`
	Alias     string    `json:"alias"` // short opaque code (e.g. XHDFHAS); survives auto-reissue
	Domains   []string  `json:"domains"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// HasKey is false for CSR-in orders, where the caller keeps the key.
	HasKey bool `json:"has_key"`
	// HasCSR is true when csr.pem is stored (CSR-in); enables auto-reissue via the same CSR.
	HasCSR bool `json:"has_csr,omitempty"`
	// KeySealed is true when the leaf key is stored as age ciphertext (key.pem.age).
	KeySealed bool `json:"key_sealed,omitempty"`
	// ACMEEnv is Let's Encrypt only: "staging" or "production" (account used on revoke).
	// Empty for AWS-issued certs - use CA instead.
	ACMEEnv string `json:"acme_env,omitempty"`
	// CA is the certificate authority: "letsencrypt" or "aws".
	// Empty on legacy certs means Let's Encrypt.
	CA string `json:"ca,omitempty"`
	// RequestedBy is the UI username or API token name that issued the cert.
	RequestedBy string `json:"requested_by,omitempty"`
	// SkipRenew disables auto-reissue for this certificate only.
	SkipRenew bool `json:"skip_renew,omitempty"`
	// Notes are admin-only freeform text (Ticket refs, external contacts, etc.).
	// Survives auto-reissue / manual reissue when copied onto the new record.
	Notes string `json:"notes,omitempty"`
	// AgeRecipients are the age1… keys used when sealing the private key
	// (generate-key). Reused on auto-reissue when config key_recipients is empty.
	AgeRecipients []string `json:"age_recipients,omitempty"`
	CertPEM       string   `json:"-"`
	KeyPEM        string   `json:"-"` // legacy plaintext only; never set for new sealed keys
	KeyAgePEM     string   `json:"-"` // armored age ciphertext
	IssuerPEM     string   `json:"-"`
	CSRPEM        string   `json:"-"`
	MetaPath      string   `json:"-"`
}

type metaFile struct {
	ID            string    `json:"id"`
	Alias         string    `json:"alias,omitempty"`
	Domains       []string  `json:"domains"`
	IssuedAt      time.Time `json:"issued_at"`
	ExpiresAt     time.Time `json:"expires_at"`
	HasKey        bool      `json:"has_key"`
	KeySealed     bool      `json:"key_sealed,omitempty"`
	ACMEEnv       string    `json:"acme_env,omitempty"`
	CA            string    `json:"ca,omitempty"`
	RequestedBy   string    `json:"requested_by,omitempty"`
	SkipRenew     bool      `json:"skip_renew,omitempty"`
	Notes         string    `json:"notes,omitempty"`
	AgeRecipients []string  `json:"age_recipients,omitempty"`
}

// SaveRequest carries one issued certificate. Exactly one of KeyPEM (the bot
// generated the key) or CSRPEM (the caller kept it) is expected to be set.
// When KeyPEM is set, AgeRecipients must contain at least one age1… public key.
// Alias, when set, is reused (auto-reissue); otherwise a new short code is allocated.
type SaveRequest struct {
	Domains       []string
	CertPEM       string
	KeyPEM        string
	IssuerPEM     string
	CSRPEM        string
	NotAfter      time.Time
	ACMEEnv       string // LE only: staging | production (empty for aws)
	CA            string // letsencrypt | aws
	AgeRecipients []string
	RequestedBy   string
	Alias         string
}

type Store struct {
	dir string
	mu  sync.Mutex
}

func New(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

// AccountDir returns the ACME account directory for one CA environment.
// Accounts are per-CA: a staging registration is not valid against production.
func (s *Store) AccountDir(env string) string {
	return filepath.Join(s.dir, "account", env)
}

// LegacyAccountDir is the shared directory used before accounts were split per
// CA. It only ever held a staging account.
func (s *Store) LegacyAccountDir() string {
	return filepath.Join(s.dir, "account")
}

func (s *Store) Save(req SaveRequest) (*Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(req.Domains) == 0 {
		return nil, fmt.Errorf("at least one domain is required")
	}

	id := sanitizeID(req.Domains[0]) + "-" + time.Now().UTC().Format("20060102-150405")
	base := filepath.Join(s.dir, "certs", id)
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, err
	}

	ca := strings.TrimSpace(req.CA)
	if ca == "" {
		ca = "letsencrypt"
	}
	acmeEnv := strings.TrimSpace(req.ACMEEnv)
	if ca == "aws" {
		acmeEnv = "" // LE staging/production does not apply
	}
	hasKey := req.KeyPEM != ""
	var keyAge []byte
	var ageRecipients []string
	if hasKey {
		sealer, err := NewSealer(req.AgeRecipients)
		if err != nil {
			return nil, fmt.Errorf("age seal private key: %w", err)
		}
		keyAge, err = sealer.Seal([]byte(req.KeyPEM))
		if err != nil {
			return nil, fmt.Errorf("age seal private key: %w", err)
		}
		ageRecipients = sealer.Recipients()
	}

	requestedBy := strings.TrimSpace(req.RequestedBy)
	alias, err := s.resolveAliasLocked(req.Alias)
	if err != nil {
		return nil, err
	}
	c := &Certificate{
		ID:            id,
		Alias:         alias,
		Domains:       append([]string(nil), req.Domains...),
		IssuedAt:      time.Now().UTC(),
		ExpiresAt:     req.NotAfter.UTC(),
		HasKey:        hasKey,
		KeySealed:     hasKey,
		ACMEEnv:       acmeEnv,
		CA:            ca,
		RequestedBy:   requestedBy,
		AgeRecipients: ageRecipients,
		CertPEM:       req.CertPEM,
		KeyAgePEM:     string(keyAge),
		IssuerPEM:     req.IssuerPEM,
		CSRPEM:        req.CSRPEM,
	}

	meta := metaFile{
		ID: id, Alias: alias, Domains: c.Domains, IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt,
		HasKey: c.HasKey, KeySealed: c.KeySealed, ACMEEnv: acmeEnv, CA: ca, RequestedBy: requestedBy,
		AgeRecipients: ageRecipients,
	}
	mb, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, err
	}
	writes := map[string][]byte{
		filepath.Join(base, "meta.json"):     mb,
		filepath.Join(base, "cert.pem"):      []byte(req.CertPEM),
		filepath.Join(base, "issuer.pem"):    []byte(req.IssuerPEM),
		filepath.Join(base, "fullchain.pem"): []byte(req.CertPEM + req.IssuerPEM),
	}
	if hasKey {
		writes[filepath.Join(base, "key.pem.age")] = keyAge
	}
	if req.CSRPEM != "" {
		writes[filepath.Join(base, "csr.pem")] = []byte(req.CSRPEM)
	}
	for path, data := range writes {
		if err := writeFileAtomic(path, data, 0o600); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func (s *Store) List() ([]Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entries, err := os.ReadDir(filepath.Join(s.dir, "certs"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []Certificate
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		c, err := s.loadLocked(e.Name(), false)
		if err != nil {
			continue
		}
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].IssuedAt.After(out[j].IssuedAt)
	})
	return out, nil
}

func (s *Store) Get(id string, withSecrets bool) (*Certificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked(id, withSecrets)
}

// Resolve looks up by exact certificate id, or by short alias (e.g. XHDFHAS).
// Alias resolution returns the latest still-valid cert with that alias so
// auto-reissue keeps the same API path working.
func (s *Store) Resolve(idOrAlias string, withSecrets bool) (*Certificate, error) {
	idOrAlias = strings.TrimSpace(idOrAlias)
	if idOrAlias == "" {
		return nil, fmt.Errorf("certificate id or alias required")
	}
	c, err := s.Get(idOrAlias, withSecrets)
	if err == nil {
		return c, nil
	}
	alias := NormalizeAlias(idOrAlias)
	if !IsShortAlias(alias) {
		return nil, err
	}
	found, ferr := s.FindActiveByAlias(alias)
	if ferr != nil {
		return nil, ferr
	}
	if found == nil {
		return nil, err
	}
	if withSecrets {
		return s.Get(found.ID, true)
	}
	return found, nil
}

// FindActiveExactDomainSet returns a still-valid cert whose domain set equals
// domains (order-independent, case-insensitive). Overlapping SANs on a
// different set (e.g. registry alone vs gitlab+registry) do not match.
func (s *Store) FindActiveExactDomainSet(domains []string) (*Certificate, error) {
	want := DomainSetKey(domains)
	if want == "" {
		return nil, fmt.Errorf("at least one domain is required")
	}
	list, err := s.List()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for i := range list {
		c := &list[i]
		if c.ExpiresAt.Before(now) || c.ExpiresAt.Equal(now) {
			continue
		}
		if DomainSetKey(c.Domains) == want {
			cp := *c
			return &cp, nil
		}
	}
	return nil, nil
}

// FindActiveByAlias returns the latest still-valid cert for a short alias.
func (s *Store) FindActiveByAlias(alias string) (*Certificate, error) {
	want := NormalizeAlias(alias)
	if !IsShortAlias(want) {
		return nil, fmt.Errorf("invalid alias")
	}
	list, err := s.List()
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	for i := range list {
		c := &list[i]
		if c.ExpiresAt.Before(now) || c.ExpiresAt.Equal(now) {
			continue
		}
		if NormalizeAlias(c.Alias) == want {
			cp := *c
			return &cp, nil
		}
	}
	return nil, nil
}

const (
	aliasLen      = 7
	aliasAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // no I/O/0/1
)

// NormalizeAlias uppercases and trims a short alias.
func NormalizeAlias(alias string) string {
	return strings.ToUpper(strings.TrimSpace(alias))
}

// IsShortAlias reports whether s is a valid opaque API alias.
func IsShortAlias(s string) bool {
	s = NormalizeAlias(s)
	if len(s) != aliasLen {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune(aliasAlphabet, r) {
			return false
		}
	}
	return true
}

func (s *Store) resolveAliasLocked(want string) (string, error) {
	want = NormalizeAlias(want)
	if want != "" {
		if !IsShortAlias(want) {
			return "", fmt.Errorf("invalid alias %q", want)
		}
		return want, nil
	}
	return s.allocAliasLocked()
}

func (s *Store) allocAliasLocked() (string, error) {
	used := s.aliasIndexLocked()
	for attempt := 0; attempt < 64; attempt++ {
		a, err := randomAlias()
		if err != nil {
			return "", err
		}
		if _, ok := used[a]; !ok {
			return a, nil
		}
	}
	return "", fmt.Errorf("could not allocate unique alias")
}

func (s *Store) aliasIndexLocked() map[string]struct{} {
	out := map[string]struct{}{}
	entries, err := os.ReadDir(filepath.Join(s.dir, "certs"))
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		mb, err := os.ReadFile(filepath.Join(s.dir, "certs", e.Name(), "meta.json"))
		if err != nil {
			continue
		}
		var meta metaFile
		if json.Unmarshal(mb, &meta) != nil {
			continue
		}
		if a := NormalizeAlias(meta.Alias); IsShortAlias(a) {
			out[a] = struct{}{}
		}
	}
	return out
}

func randomAlias() (string, error) {
	buf := make([]byte, aliasLen)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	out := make([]byte, aliasLen)
	for i := range buf {
		out[i] = aliasAlphabet[int(buf[i])%len(aliasAlphabet)]
	}
	return string(out), nil
}

// DomainSetKey normalizes a domain list into a stable set fingerprint.
func DomainSetKey(domains []string) string {
	norm := normalizeDomainSet(domains)
	if len(norm) == 0 {
		return ""
	}
	return strings.Join(norm, "\n")
}

func normalizeDomainSet(domains []string) []string {
	seen := map[string]struct{}{}
	var norm []string
	for _, d := range domains {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimSuffix(d, ".")
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		norm = append(norm, d)
	}
	sort.Strings(norm)
	return norm
}

func (s *Store) loadLocked(id string, withSecrets bool) (*Certificate, error) {
	base := filepath.Join(s.dir, "certs", id)
	mb, err := os.ReadFile(filepath.Join(base, "meta.json"))
	if err != nil {
		return nil, fmt.Errorf("certificate %q not found", id)
	}
	var meta metaFile
	if err := json.Unmarshal(mb, &meta); err != nil {
		return nil, err
	}
	alias := NormalizeAlias(meta.Alias)
	if !IsShortAlias(alias) {
		a, err := s.allocAliasLocked()
		if err != nil {
			return nil, err
		}
		alias = a
		meta.Alias = alias
		mb, err := json.MarshalIndent(meta, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := writeFileAtomic(filepath.Join(base, "meta.json"), mb, 0o600); err != nil {
			return nil, err
		}
	}
	ca := strings.TrimSpace(meta.CA)
	if ca == "" {
		ca = "letsencrypt"
	}
	c := &Certificate{
		ID:            meta.ID,
		Alias:         alias,
		Domains:       meta.Domains,
		IssuedAt:      meta.IssuedAt,
		ExpiresAt:     meta.ExpiresAt,
		HasKey:        meta.HasKey,
		KeySealed:     meta.KeySealed,
		ACMEEnv:       meta.ACMEEnv,
		CA:            ca,
		RequestedBy:   meta.RequestedBy,
		SkipRenew:     meta.SkipRenew,
		Notes:         meta.Notes,
		AgeRecipients: append([]string(nil), meta.AgeRecipients...),
		MetaPath:      base,
	}
	agePath := filepath.Join(base, "key.pem.age")
	plainPath := filepath.Join(base, "key.pem")
	csrPath := filepath.Join(base, "csr.pem")
	if _, err := os.Stat(csrPath); err == nil {
		c.HasCSR = true
	}
	if !c.HasKey {
		// Certificates stored before CSR-in / age sealing may lack has_key.
		if _, err := os.Stat(agePath); err == nil {
			c.HasKey = true
			c.KeySealed = true
		} else if _, err := os.Stat(plainPath); err == nil {
			c.HasKey = true
		}
	}
	if withSecrets {
		certPEM, err := os.ReadFile(filepath.Join(base, "cert.pem"))
		if err != nil {
			return nil, err
		}
		c.CertPEM = string(certPEM)
		if keyAge, err := os.ReadFile(agePath); err == nil {
			c.KeyAgePEM = string(keyAge)
			c.KeySealed = true
		} else if !os.IsNotExist(err) {
			return nil, err
		} else if keyPEM, err := os.ReadFile(plainPath); err == nil {
			// Legacy plaintext keys from before age sealing.
			c.KeyPEM = string(keyPEM)
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		csrPEM, _ := os.ReadFile(csrPath)
		issuerPEM, _ := os.ReadFile(filepath.Join(base, "issuer.pem"))
		c.CSRPEM = string(csrPEM)
		if c.CSRPEM != "" {
			c.HasCSR = true
		}
		c.IssuerPEM = string(issuerPEM)
	}
	return c, nil
}

// MaxNotesLen caps freeform admin notes stored on a certificate.
const MaxNotesLen = 4096

// SetSkipRenew enables or disables auto-reissue for one certificate.
func (s *Store) SetSkipRenew(id string, skip bool) error {
	return s.updateMeta(id, func(meta *metaFile) error {
		meta.SkipRenew = skip
		return nil
	})
}

// SetNotes sets admin notes on a certificate (Ticket refs, external contacts, etc.).
// Empty notes clears the field. Notes longer than MaxNotesLen are rejected.
func (s *Store) SetNotes(id string, notes string) error {
	notes = strings.TrimSpace(notes)
	if len(notes) > MaxNotesLen {
		return fmt.Errorf("notes too long (max %d characters)", MaxNotesLen)
	}
	return s.updateMeta(id, func(meta *metaFile) error {
		meta.Notes = notes
		return nil
	})
}

func (s *Store) updateMeta(id string, mut func(*metaFile) error) error {
	id = strings.TrimSpace(id)
	if id == "" || strings.Contains(id, "..") || strings.ContainsAny(id, `/\`) {
		return fmt.Errorf("invalid certificate id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	base := filepath.Join(s.dir, "certs", id)
	path := filepath.Join(base, "meta.json")
	mb, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("certificate %q not found", id)
		}
		return err
	}
	var meta metaFile
	if err := json.Unmarshal(mb, &meta); err != nil {
		return err
	}
	if err := mut(&meta); err != nil {
		return err
	}
	out, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, out, 0o600)
}

// Delete removes a certificate directory from local storage. It does not
// contact Let's Encrypt; use Issuer.Revoke for CA revocation.
func (s *Store) Delete(id string) error {
	id = strings.TrimSpace(id)
	if id == "" || strings.Contains(id, "..") || strings.ContainsAny(id, `/\`) {
		return fmt.Errorf("invalid certificate id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	base := filepath.Join(s.dir, "certs", id)
	if _, err := os.Stat(filepath.Join(base, "meta.json")); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("certificate %q not found", id)
		}
		return err
	}
	return os.RemoveAll(base)
}

func sanitizeID(domain string) string {
	d := strings.ToLower(domain)
	d = strings.ReplaceAll(d, "*", "wildcard")
	d = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '.':
			return r
		default:
			return '-'
		}
	}, d)
	return d
}
