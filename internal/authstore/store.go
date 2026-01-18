package authstore

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"example.com/acme-bot/internal/auth"
	"golang.org/x/crypto/bcrypt"
)

const (
	RoleAdmin = "admin"
	RoleUser  = "user"
)

type User struct {
	Username     string   `json:"username"`
	PasswordHash string   `json:"password_hash,omitempty"` // empty for directory-only accounts
	Role         string   `json:"role"`                    // admin | user
	Source       string   `json:"source,omitempty"`        // local (default) | ad
	Disabled     bool     `json:"disabled"`
	ADGroups     []string `json:"ad_groups,omitempty"` // last-seen memberOf (+CNs); not stored in session cookie
}

type ZoneRequesters struct {
	LocalUsers []string `json:"local_users"`
	ADGroups   []string `json:"ad_groups"`
}

// DefaultNotifyEmail is used when an allowlist has no notify_emails, or when no
// allowlist matches a certificate's domains. main sets it to the config "email"
// at startup.
var DefaultNotifyEmail = "hostmaster@example.com"

type Zone struct {
	ID      string   `json:"id"`
	Label   string   `json:"label"`
	Domains []string `json:"domains"`
	Notes   string   `json:"notes,omitempty"`
	// NotifyEmails are contacts for later certificate notifications. Empty means
	// DefaultNotifyEmail when resolving.
	NotifyEmails []string `json:"notify_emails,omitempty"`
	// Issuers lists which CAs this allowlist may use: letsencrypt, aws.
	// Empty means both (backward compatible).
	Issuers []string `json:"issuers,omitempty"`
	// DefaultIssuer is used when a request omits issuer and this allowlist
	// covers the domains. Empty falls through to global/admin/config default.
	DefaultIssuer string `json:"default_issuer,omitempty"`
	// ExternalDNS: challenge CNAMEs live at an external registrar/DNS.
	// Pre-issue CNAME checks use the container/host resolvers (/etc/resolv.conf),
	// not the ACME BIND update nameservers.
	ExternalDNS bool           `json:"external_dns,omitempty"`
	Requesters  ZoneRequesters `json:"requesters"`
}

// IssuerSettings is Admin-editable global CA default (auth/issuer.json).
// Empty DefaultIssuer means fall back to config.yaml default_issuer.
type IssuerSettings struct {
	DefaultIssuer string `json:"default_issuer"`
}

type APIToken struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	TokenSHA256 string     `json:"token_sha256"`
	ZoneIDs     []string   `json:"zone_ids"`
	CreatedAt   time.Time  `json:"created_at"`
	CreatedBy   string     `json:"created_by"`
	RotatedAt   *time.Time `json:"rotated_at,omitempty"`
	RotatedBy   string     `json:"rotated_by,omitempty"`
	Revoked     bool       `json:"revoked"`
}

type ADConfig struct {
	Enabled           bool     `json:"enabled"`
	URL               string   `json:"url"`
	BindDN            string   `json:"bind_dn"`
	BindPassword      string   `json:"bind_password"`
	BaseDN            string   `json:"base_dn"`
	UserFilter        string   `json:"user_filter"` // e.g. (sAMAccountName=%s)
	AdminGroups       []string `json:"admin_groups"`
	UserGroups        []string `json:"user_groups"`
	InsecureTLS       bool     `json:"insecure_tls"`
	ConnectTimeoutSec int      `json:"connect_timeout_sec"`
}

// DNSCheckConfig holds resolvers used for pre-issue CNAME checks on allowlists
// marked ExternalDNS (internal recursive DNS that can see registrar zones).
type DNSCheckConfig struct {
	ExternalResolvers []string `json:"external_resolvers"`
}

// RenewConfig is Admin-editable auto-reissue settings (auth/renew.json).
// LetsEncryptBefore is a Go duration ("336h") or day form ("14d"). Empty means
// fall back to config.yaml renew.letsencrypt_before.
type RenewConfig struct {
	Enabled           bool   `json:"enabled"`
	LetsEncryptBefore string `json:"letsencrypt_before"`
}

// DefaultEmailFrom is used when Admin → Notifications leaves From blank.
const DefaultEmailFrom = "acme-bot <noreply@example.com>"

// EmailConfig is Admin-editable mail relay settings for certificate notifications
// (auth/email.json). ServerToken is write-only in the UI (blank keeps previous).
type EmailConfig struct {
	Enabled       bool   `json:"enabled"`
	APIURL        string `json:"api_url"`
	ServerToken   string `json:"server_token"`
	From          string `json:"from"`
	PublicBaseURL string `json:"public_base_url,omitempty"` // optional, e.g. https://acme-bot.example.com
}

// CertNotifyState tracks per-certificate email dedupe and renew failure streaks
// (auth/notify_state.json).
type CertNotifyState struct {
	ExpirySent       map[string]string `json:"expiry_sent,omitempty"` // "13"|"7"|"1" -> RFC3339
	FailStreak       int               `json:"fail_streak,omitempty"`
	LastFailNotifyAt string            `json:"last_fail_notify_at,omitempty"`
}

// NotifyStateFile is the on-disk map of cert id → notify state.
type NotifyStateFile struct {
	Certs map[string]CertNotifyState `json:"certs"`
}

type Store struct {
	dir string
	mu  sync.Mutex
}

func New(dataDir string) (*Store, error) {
	dir := filepath.Join(dataDir, "auth")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir}
	for _, name := range []string{"users.json", "zones.json", "tokens.json", "ad.json", "dns_check.json", "renew.json", "issuer.json", "email.json", "notify_state.json"} {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); os.IsNotExist(err) {
			var empty any
			switch name {
			case "users.json":
				empty = []User{}
			case "zones.json":
				empty = []Zone{}
			case "tokens.json":
				empty = []APIToken{}
			case "ad.json":
				empty = ADConfig{UserFilter: "(sAMAccountName=%s)", ConnectTimeoutSec: 10}
			case "dns_check.json":
				empty = DNSCheckConfig{ExternalResolvers: []string{}}
			case "renew.json":
				empty = RenewConfig{Enabled: true, LetsEncryptBefore: "14d"}
			case "issuer.json":
				empty = IssuerSettings{}
			case "email.json":
				empty = EmailConfig{
					Enabled: false,
					From:    DefaultEmailFrom,
				}
			case "notify_state.json":
				empty = NotifyStateFile{Certs: map[string]CertNotifyState{}}
			}
			if err := s.writeJSON(path, empty); err != nil {
				return nil, err
			}
		}
	}
	return s, nil
}

func (s *Store) BootstrapAdmin(username, password string) error {
	if strings.TrimSpace(username) == "" || password == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.loadUsers()
	if err != nil {
		return err
	}
	if len(users) > 0 {
		return nil
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	users = append(users, User{
		Username:     strings.ToLower(strings.TrimSpace(username)),
		PasswordHash: string(hash),
		Role:         RoleAdmin,
		Source:       "local",
	})
	return s.saveUsers(users)
}

func (s *Store) AuthenticateLocal(username, password string) (*User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.loadUsers()
	if err != nil {
		return nil, err
	}
	u := findUser(users, username)
	if u == nil || u.Disabled {
		return nil, fmt.Errorf("invalid credentials")
	}
	if u.PasswordHash == "" || u.Source == "ad" {
		return nil, fmt.Errorf("invalid credentials")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(u.PasswordHash), []byte(password)); err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}
	cp := *u
	return &cp, nil
}

// EnsureADUser records a directory login. New accounts get role user (or admin
// if preferAdmin on first create). Existing role assignments are kept.
// groups are persisted on the user record (session cookies cannot hold memberOf).
func (s *Store) EnsureADUser(username string, preferAdmin bool, groups []string) (*User, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" {
		return nil, fmt.Errorf("username required")
	}
	if groups == nil {
		groups = []string{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.loadUsers()
	if err != nil {
		return nil, err
	}
	if u := findUser(users, username); u != nil {
		if u.Disabled {
			return nil, fmt.Errorf("account disabled")
		}
		u.Source = "ad"
		u.ADGroups = append([]string(nil), groups...)
		if err := s.saveUsers(users); err != nil {
			return nil, err
		}
		cp := *u
		cp.ADGroups = append([]string(nil), u.ADGroups...)
		return &cp, nil
	}
	role := RoleUser
	if preferAdmin {
		role = RoleAdmin
	}
	users = append(users, User{
		Username: username,
		Role:     role,
		Source:   "ad",
		ADGroups: append([]string(nil), groups...),
	})
	if err := s.saveUsers(users); err != nil {
		return nil, err
	}
	return &User{Username: username, Role: role, Source: "ad", ADGroups: append([]string(nil), groups...)}, nil
}

// GetUser returns a user by username (password hash stripped).
func (s *Store) GetUser(username string) (*User, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.loadUsers()
	if err != nil {
		return nil, err
	}
	u := findUser(users, username)
	if u == nil {
		return nil, fmt.Errorf("user not found")
	}
	cp := *u
	cp.PasswordHash = ""
	if cp.ADGroups != nil {
		cp.ADGroups = append([]string(nil), u.ADGroups...)
	}
	return &cp, nil
}

// SetUserRole changes a user's role. actor is the admin performing the change.
// Local admins cannot be demoted to user. Nobody can demote themselves.
func (s *Store) SetUserRole(username, role, actor string) error {
	if role != RoleAdmin && role != RoleUser {
		return fmt.Errorf("role must be admin or user")
	}
	username = strings.ToLower(strings.TrimSpace(username))
	actor = strings.ToLower(strings.TrimSpace(actor))
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.loadUsers()
	if err != nil {
		return err
	}
	u := findUser(users, username)
	if u == nil {
		return fmt.Errorf("user not found")
	}
	if u.Role == RoleAdmin && role == RoleUser {
		if actor != "" && strings.EqualFold(u.Username, actor) {
			return fmt.Errorf("cannot demote your own account")
		}
		if u.Source != "ad" {
			return fmt.Errorf("local admin cannot be demoted to user")
		}
	}
	u.Role = role
	return s.saveUsers(users)
}

func (s *Store) ListUsers() ([]User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.loadUsers()
	if err != nil {
		return nil, err
	}
	out := make([]User, len(users))
	copy(out, users)
	for i := range out {
		out[i].PasswordHash = ""
	}
	return out, nil
}

func (s *Store) CreateUser(username, password, role string) error {
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" || password == "" {
		return fmt.Errorf("username and password required")
	}
	if role != RoleAdmin && role != RoleUser {
		return fmt.Errorf("role must be admin or user")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.loadUsers()
	if err != nil {
		return err
	}
	if findUser(users, username) != nil {
		return fmt.Errorf("user %q already exists", username)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	users = append(users, User{Username: username, PasswordHash: string(hash), Role: role, Source: "local"})
	return s.saveUsers(users)
}

// SetUserDisabled enables or disables an account. actor is the admin performing
// the change. You cannot disable yourself; local admins cannot be disabled.
func (s *Store) SetUserDisabled(username string, disabled bool, actor string) error {
	username = strings.ToLower(strings.TrimSpace(username))
	actor = strings.ToLower(strings.TrimSpace(actor))
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.loadUsers()
	if err != nil {
		return err
	}
	u := findUser(users, username)
	if u == nil {
		return fmt.Errorf("user not found")
	}
	if disabled {
		if actor != "" && strings.EqualFold(u.Username, actor) {
			return fmt.Errorf("cannot disable your own account")
		}
		if u.Role == RoleAdmin && u.Source != "ad" {
			return fmt.Errorf("local admin cannot be disabled")
		}
	}
	u.Disabled = disabled
	return s.saveUsers(users)
}

// DeleteUser removes an account from the local store (local or AD mirror).
// This does not change Active Directory. A deleted AD user can reappear on
// next successful directory sign-in unless they remain disabled in AD.
// Prefer Disable to block login while keeping role/allowlists.
// actor cannot delete themselves; the builtin local "admin" account cannot be
// deleted; the last enabled admin cannot be deleted. Other local admins
// (e.g. admin1) may be deleted when another admin remains.
func (s *Store) DeleteUser(username, actor string) error {
	username = strings.ToLower(strings.TrimSpace(username))
	actor = strings.ToLower(strings.TrimSpace(actor))
	if username == "" {
		return fmt.Errorf("username required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.loadUsers()
	if err != nil {
		return err
	}
	u := findUser(users, username)
	if u == nil {
		return fmt.Errorf("user not found")
	}
	if actor != "" && strings.EqualFold(u.Username, actor) {
		return fmt.Errorf("cannot delete your own account")
	}
	if isBuiltinLocalAdmin(u) {
		return fmt.Errorf("builtin local admin cannot be deleted")
	}
	if u.Role == RoleAdmin && !u.Disabled && countEnabledAdmins(users) <= 1 {
		return fmt.Errorf("cannot delete the last admin")
	}
	out := make([]User, 0, len(users)-1)
	for _, x := range users {
		if strings.EqualFold(x.Username, username) {
			continue
		}
		out = append(out, x)
	}
	if err := s.saveUsers(out); err != nil {
		return err
	}
	return s.syncUserLocalZonesLocked(username, nil)
}

func countEnabledAdmins(users []User) int {
	n := 0
	for _, u := range users {
		if u.Role == RoleAdmin && !u.Disabled {
			n++
		}
	}
	return n
}

// isBuiltinLocalAdmin is the bootstrap local account named "admin" (not AD).
func isBuiltinLocalAdmin(u *User) bool {
	if u == nil {
		return false
	}
	return strings.EqualFold(u.Username, "admin") && u.Source != "ad"
}

// ZonesForUser returns allowlist ids that list username under LocalUsers.
func (s *Store) ZonesForUser(username string) ([]string, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	zones, err := s.ListZones()
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, z := range zones {
		for _, u := range z.Requesters.LocalUsers {
			if u == username {
				ids = append(ids, z.ID)
				break
			}
		}
	}
	return ids, nil
}

// SetUserZones sets which allowlists grant username direct access (LocalUsers).
// AD group grants on allowlists are unchanged. Empty zoneIDs clears all direct grants.
func (s *Store) SetUserZones(username string, zoneIDs []string) error {
	username = strings.ToLower(strings.TrimSpace(username))
	if username == "" {
		return fmt.Errorf("username required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	users, err := s.loadUsers()
	if err != nil {
		return err
	}
	if findUser(users, username) == nil {
		return fmt.Errorf("user not found")
	}
	zones, err := s.loadZones()
	if err != nil {
		return err
	}
	want := map[string]struct{}{}
	for _, id := range zoneIDs {
		id = slug(id)
		if id == "" {
			continue
		}
		found := false
		for _, z := range zones {
			if z.ID == id {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("allowlist %q not found", id)
		}
		want[id] = struct{}{}
	}
	return s.syncUserLocalZonesLocked(username, want)
}

// syncUserLocalZonesLocked updates LocalUsers across all zones. Caller holds s.mu.
// want nil or empty clears the user from every allowlist.
func (s *Store) syncUserLocalZonesLocked(username string, want map[string]struct{}) error {
	zones, err := s.loadZones()
	if err != nil {
		return err
	}
	for i := range zones {
		kept := make([]string, 0, len(zones[i].Requesters.LocalUsers))
		for _, u := range zones[i].Requesters.LocalUsers {
			if u != username {
				kept = append(kept, u)
			}
		}
		if _, need := want[zones[i].ID]; need {
			kept = append(kept, username)
		}
		zones[i].Requesters.LocalUsers = kept
	}
	return s.saveZones(zones)
}

func (s *Store) ListZones() ([]Zone, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadZones()
}

func (s *Store) GetZone(id string) (*Zone, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	zones, err := s.loadZones()
	if err != nil {
		return nil, err
	}
	for i := range zones {
		if zones[i].ID == id {
			z := zones[i]
			return &z, nil
		}
	}
	return nil, fmt.Errorf("zone not found")
}

func (s *Store) SaveZone(z Zone) error {
	z.ID = slug(z.ID)
	if z.ID == "" {
		return fmt.Errorf("zone id required")
	}
	if z.Label == "" {
		z.Label = z.ID
	}
	if z.Requesters.LocalUsers == nil {
		z.Requesters.LocalUsers = []string{}
	}
	if z.Requesters.ADGroups == nil {
		z.Requesters.ADGroups = []string{}
	}
	for i, u := range z.Requesters.LocalUsers {
		z.Requesters.LocalUsers[i] = strings.ToLower(strings.TrimSpace(u))
	}
	emails, err := NormalizeNotifyEmails(z.NotifyEmails)
	if err != nil {
		return err
	}
	z.NotifyEmails = emails
	issuers, err := NormalizeIssuers(z.Issuers)
	if err != nil {
		return err
	}
	z.Issuers = issuers
	def := normalizeIssuerName(z.DefaultIssuer)
	if def != "" {
		if !issuerInList(issuers, def) {
			return fmt.Errorf("default_issuer %q is not in allowlist issuers", def)
		}
	}
	z.DefaultIssuer = def
	s.mu.Lock()
	defer s.mu.Unlock()
	zones, err := s.loadZones()
	if err != nil {
		return err
	}
	found := false
	for i := range zones {
		if zones[i].ID == z.ID {
			zones[i] = z
			found = true
			break
		}
	}
	if !found {
		zones = append(zones, z)
	}
	return s.saveZones(zones)
}

// NormalizeNotifyEmails trims, lowercases, dedupes, and validates addresses.
// Empty input yields an empty slice (caller may apply DefaultNotifyEmail).
func NormalizeNotifyEmails(in []string) ([]string, error) {
	seen := map[string]struct{}{}
	var out []string
	for _, raw := range in {
		e := strings.ToLower(strings.TrimSpace(raw))
		if e == "" {
			continue
		}
		if !strings.Contains(e, "@") || strings.HasPrefix(e, "@") || strings.HasSuffix(e, "@") {
			return nil, fmt.Errorf("invalid notify email %q", raw)
		}
		if _, ok := seen[e]; ok {
			continue
		}
		seen[e] = struct{}{}
		out = append(out, e)
	}
	return out, nil
}

// NotifyEmailsForDomains returns notification contacts for a certificate's SANs
// by unioning emails from every allowlist that matches any domain. Matching
// allowlists with an empty list contribute DefaultNotifyEmail. No match → default.
func (s *Store) NotifyEmailsForDomains(domains []string) ([]string, error) {
	zones, err := s.ListZones()
	if err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	var out []string
	add := func(emails []string) {
		for _, e := range emails {
			if _, ok := seen[e]; ok {
				continue
			}
			seen[e] = struct{}{}
			out = append(out, e)
		}
	}
	matched := false
	for _, z := range zones {
		covers := false
		for _, d := range domains {
			if auth.MatchDomainList(z.Domains, d) {
				covers = true
				break
			}
		}
		if !covers {
			continue
		}
		matched = true
		if len(z.NotifyEmails) == 0 {
			add([]string{DefaultNotifyEmail})
			continue
		}
		add(z.NotifyEmails)
	}
	if !matched || len(out) == 0 {
		return []string{DefaultNotifyEmail}, nil
	}
	sort.Strings(out)
	return out, nil
}

func (s *Store) DeleteZone(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	zones, err := s.loadZones()
	if err != nil {
		return err
	}
	out := zones[:0]
	for _, z := range zones {
		if z.ID != id {
			out = append(out, z)
		}
	}
	return s.saveZones(out)
}

// EffectiveZoneIDs returns zone ids a UI principal may use.
func (s *Store) EffectiveZoneIDs(username string, role string, adGroups []string) ([]string, error) {
	if role == RoleAdmin {
		zones, err := s.ListZones()
		if err != nil {
			return nil, err
		}
		ids := make([]string, 0, len(zones))
		for _, z := range zones {
			ids = append(ids, z.ID)
		}
		return ids, nil
	}
	username = strings.ToLower(strings.TrimSpace(username))
	groupSet := map[string]struct{}{}
	for _, g := range adGroups {
		groupSet[strings.ToLower(strings.TrimSpace(g))] = struct{}{}
	}
	zones, err := s.ListZones()
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, z := range zones {
		for _, u := range z.Requesters.LocalUsers {
			if u == username {
				ids = append(ids, z.ID)
				goto next
			}
		}
		for _, g := range z.Requesters.ADGroups {
			if _, ok := groupSet[strings.ToLower(strings.TrimSpace(g))]; ok {
				ids = append(ids, z.ID)
				goto next
			}
		}
	next:
	}
	return ids, nil
}

// DomainUsesExternalDNS reports whether any allowlist covering domain has
// ExternalDNS enabled (challenge CNAME checked via host/system resolvers).
func (s *Store) DomainUsesExternalDNS(domain string) (bool, error) {
	zones, err := s.ListZones()
	if err != nil {
		return false, err
	}
	for _, z := range zones {
		if !z.ExternalDNS {
			continue
		}
		if auth.MatchDomainList(z.Domains, domain) {
			return true, nil
		}
	}
	return false, nil
}

func (s *Store) DomainsForZoneIDs(zoneIDs []string) ([]string, error) {
	set := map[string]struct{}{}
	for _, id := range zoneIDs {
		set[id] = struct{}{}
	}
	zones, err := s.ListZones()
	if err != nil {
		return nil, err
	}
	var domains []string
	for _, z := range zones {
		if _, ok := set[z.ID]; !ok {
			continue
		}
		domains = append(domains, z.Domains...)
	}
	return domains, nil
}

func (s *Store) ListTokens() ([]APIToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadTokens()
}

// CreateToken returns plaintext once.
func (s *Store) CreateToken(name, createdBy string, zoneIDs []string) (plaintext string, tok APIToken, err error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", APIToken{}, fmt.Errorf("name required")
	}
	if len(zoneIDs) == 0 {
		return "", APIToken{}, fmt.Errorf("at least one zone required")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", APIToken{}, err
	}
	plaintext = hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(plaintext))
	tok = APIToken{
		ID:          hex.EncodeToString(sum[:8]),
		Name:        name,
		TokenSHA256: hex.EncodeToString(sum[:]),
		ZoneIDs:     append([]string(nil), zoneIDs...),
		CreatedAt:   time.Now().UTC(),
		CreatedBy:   createdBy,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens, err := s.loadTokens()
	if err != nil {
		return "", APIToken{}, err
	}
	tokens = append(tokens, tok)
	if err := s.saveTokens(tokens); err != nil {
		return "", APIToken{}, err
	}
	return plaintext, tok, nil
}

func (s *Store) GetToken(id string) (*APIToken, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens, err := s.loadTokens()
	if err != nil {
		return nil, err
	}
	for i := range tokens {
		if tokens[i].ID == id {
			t := tokens[i]
			return &t, nil
		}
	}
	return nil, fmt.Errorf("token not found")
}

// UpdateToken changes name and allowlists. The secret is unchanged.
func (s *Store) UpdateToken(id, name string, zoneIDs []string) error {
	id = strings.TrimSpace(id)
	name = strings.TrimSpace(name)
	if id == "" {
		return fmt.Errorf("token id required")
	}
	if name == "" {
		return fmt.Errorf("name required")
	}
	if len(zoneIDs) == 0 {
		return fmt.Errorf("at least one zone required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens, err := s.loadTokens()
	if err != nil {
		return err
	}
	for i := range tokens {
		if tokens[i].ID != id {
			continue
		}
		if tokens[i].Revoked {
			return fmt.Errorf("cannot edit a revoked token")
		}
		tokens[i].Name = name
		tokens[i].ZoneIDs = append([]string(nil), zoneIDs...)
		return s.saveTokens(tokens)
	}
	return fmt.Errorf("token not found")
}

// RotateToken issues a new secret; plaintext is returned once. Allowlists stay.
func (s *Store) RotateToken(id, rotatedBy string) (plaintext string, err error) {
	id = strings.TrimSpace(id)
	rotatedBy = strings.ToLower(strings.TrimSpace(rotatedBy))
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	plaintext = hex.EncodeToString(b)
	sum := sha256.Sum256([]byte(plaintext))
	now := time.Now().UTC()
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens, err := s.loadTokens()
	if err != nil {
		return "", err
	}
	for i := range tokens {
		if tokens[i].ID != id {
			continue
		}
		if tokens[i].Revoked {
			return "", fmt.Errorf("cannot rotate a revoked token")
		}
		tokens[i].TokenSHA256 = hex.EncodeToString(sum[:])
		tokens[i].RotatedAt = &now
		tokens[i].RotatedBy = rotatedBy
		if err := s.saveTokens(tokens); err != nil {
			return "", err
		}
		return plaintext, nil
	}
	return "", fmt.Errorf("token not found")
}

func (s *Store) RevokeToken(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens, err := s.loadTokens()
	if err != nil {
		return err
	}
	found := false
	for i := range tokens {
		if tokens[i].ID == id {
			tokens[i].Revoked = true
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("token not found")
	}
	return s.saveTokens(tokens)
}

// DeleteToken permanently removes a revoked token from the store.
func (s *Store) DeleteToken(id string) (*APIToken, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("token id required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens, err := s.loadTokens()
	if err != nil {
		return nil, err
	}
	var removed *APIToken
	out := make([]APIToken, 0, len(tokens))
	for i := range tokens {
		if tokens[i].ID != id {
			out = append(out, tokens[i])
			continue
		}
		if !tokens[i].Revoked {
			return nil, fmt.Errorf("only revoked tokens can be deleted; revoke first")
		}
		t := tokens[i]
		removed = &t
	}
	if removed == nil {
		return nil, fmt.Errorf("token not found")
	}
	if err := s.saveTokens(out); err != nil {
		return nil, err
	}
	return removed, nil
}

func (s *Store) LookupToken(plaintext string) (*APIToken, error) {
	sum := sha256.Sum256([]byte(plaintext))
	h := hex.EncodeToString(sum[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	tokens, err := s.loadTokens()
	if err != nil {
		return nil, err
	}
	for i := range tokens {
		if tokens[i].Revoked {
			continue
		}
		if tokens[i].TokenSHA256 == h {
			t := tokens[i]
			return &t, nil
		}
	}
	return nil, fmt.Errorf("unauthorized")
}

func (s *Store) GetAD() (ADConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadAD()
}

func (s *Store) SaveAD(cfg ADConfig) error {
	if cfg.UserFilter == "" {
		cfg.UserFilter = "(sAMAccountName=%s)"
	}
	if cfg.ConnectTimeoutSec <= 0 {
		cfg.ConnectTimeoutSec = 10
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, err := s.loadAD()
	if err != nil {
		return err
	}
	// Keep previous bind password when form submits empty (write-only field).
	if cfg.BindPassword == "" {
		cfg.BindPassword = prev.BindPassword
	}
	return s.saveAD(cfg)
}

func (s *Store) GetDNSCheck() (DNSCheckConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadDNSCheck()
}

func (s *Store) SaveDNSCheck(cfg DNSCheckConfig) error {
	out := make([]string, 0, len(cfg.ExternalResolvers))
	seen := map[string]struct{}{}
	for _, r := range cfg.ExternalResolvers {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if _, ok := seen[r]; ok {
			continue
		}
		seen[r] = struct{}{}
		out = append(out, r)
	}
	cfg.ExternalResolvers = out
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeJSON(filepath.Join(s.dir, "dns_check.json"), cfg)
}

// ExternalResolvers returns configured resolvers for ExternalDNS CNAME checks.
func (s *Store) ExternalResolvers() ([]string, error) {
	cfg, err := s.GetDNSCheck()
	if err != nil {
		return nil, err
	}
	return append([]string(nil), cfg.ExternalResolvers...), nil
}

func (s *Store) GetRenew() (RenewConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadRenew()
}

func (s *Store) SaveRenew(cfg RenewConfig) error {
	before := strings.TrimSpace(cfg.LetsEncryptBefore)
	if before != "" {
		if _, err := ParseRenewBefore(before); err != nil {
			return fmt.Errorf("letsencrypt_before: %w", err)
		}
	}
	cfg.LetsEncryptBefore = before
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeJSON(filepath.Join(s.dir, "renew.json"), cfg)
}

// EffectiveRenewBefore returns the Admin renew-before duration. Empty Admin
// field means the product default of 14 days (yamlFallback is used only when
// positive and Admin is empty, for backward compatibility with config.yaml).
func (s *Store) EffectiveRenewBefore(yamlFallback time.Duration) (time.Duration, bool, error) {
	cfg, err := s.GetRenew()
	if err != nil {
		return 0, false, err
	}
	if !cfg.Enabled {
		return 0, false, nil
	}
	const defaultBefore = 14 * 24 * time.Hour
	if strings.TrimSpace(cfg.LetsEncryptBefore) == "" {
		// Prefer explicit config.yaml when set; otherwise product default 14d.
		if yamlFallback > 0 {
			return yamlFallback, true, nil
		}
		return defaultBefore, true, nil
	}
	d, err := ParseRenewBefore(cfg.LetsEncryptBefore)
	if err != nil {
		return 0, false, err
	}
	return d, true, nil
}

// ParseRenewBefore accepts Go durations ("720h", "30m") or day shorthand ("30d").
func ParseRenewBefore(s string) (time.Duration, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(s, "d")))
		if err != nil || n < 0 {
			return 0, fmt.Errorf("invalid day duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, err
	}
	if d < 0 {
		return 0, fmt.Errorf("duration must be non-negative")
	}
	return d, nil
}

func findUser(users []User, username string) *User {
	username = strings.ToLower(strings.TrimSpace(username))
	for i := range users {
		if users[i].Username == username {
			return &users[i]
		}
	}
	return nil
}

func slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, " ", "-")
	return s
}

func (s *Store) loadUsers() ([]User, error) {
	var users []User
	if err := s.readJSON(filepath.Join(s.dir, "users.json"), &users); err != nil {
		return nil, err
	}
	if users == nil {
		users = []User{}
	}
	return users, nil
}

func (s *Store) saveUsers(users []User) error {
	return s.writeJSON(filepath.Join(s.dir, "users.json"), users)
}

func (s *Store) loadZones() ([]Zone, error) {
	var zones []Zone
	if err := s.readJSON(filepath.Join(s.dir, "zones.json"), &zones); err != nil {
		return nil, err
	}
	if zones == nil {
		zones = []Zone{}
	}
	return zones, nil
}

func (s *Store) saveZones(zones []Zone) error {
	return s.writeJSON(filepath.Join(s.dir, "zones.json"), zones)
}

func (s *Store) loadTokens() ([]APIToken, error) {
	var tokens []APIToken
	if err := s.readJSON(filepath.Join(s.dir, "tokens.json"), &tokens); err != nil {
		return nil, err
	}
	if tokens == nil {
		tokens = []APIToken{}
	}
	return tokens, nil
}

func (s *Store) saveTokens(tokens []APIToken) error {
	return s.writeJSON(filepath.Join(s.dir, "tokens.json"), tokens)
}

func (s *Store) loadDNSCheck() (DNSCheckConfig, error) {
	var cfg DNSCheckConfig
	if err := s.readJSON(filepath.Join(s.dir, "dns_check.json"), &cfg); err != nil {
		if os.IsNotExist(err) {
			return DNSCheckConfig{ExternalResolvers: []string{}}, nil
		}
		return DNSCheckConfig{}, err
	}
	if cfg.ExternalResolvers == nil {
		cfg.ExternalResolvers = []string{}
	}
	return cfg, nil
}

func (s *Store) loadRenew() (RenewConfig, error) {
	var cfg RenewConfig
	if err := s.readJSON(filepath.Join(s.dir, "renew.json"), &cfg); err != nil {
		if os.IsNotExist(err) {
			return RenewConfig{Enabled: true, LetsEncryptBefore: "14d"}, nil
		}
		return RenewConfig{}, err
	}
	if strings.TrimSpace(cfg.LetsEncryptBefore) == "" {
		cfg.LetsEncryptBefore = "14d"
	}
	return cfg, nil
}

func (s *Store) loadAD() (ADConfig, error) {
	var cfg ADConfig
	if err := s.readJSON(filepath.Join(s.dir, "ad.json"), &cfg); err != nil {
		return ADConfig{}, err
	}
	return cfg, nil
}

func (s *Store) saveAD(cfg ADConfig) error {
	return s.writeJSON(filepath.Join(s.dir, "ad.json"), cfg)
}

func (s *Store) readJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func (s *Store) writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
