package authstore

import (
	"crypto/tls"
	"fmt"
	"strings"
	"time"

	ldap "github.com/go-ldap/ldap/v3"
)

type LDAPIdentity struct {
	Username string
	Role     string
	Groups   []string
}

// LDAPGroupRef is a group DN with extracted CN for copy-paste.
type LDAPGroupRef struct {
	CN string
	DN string
}

// LDAPBrowseEntry is a directory object shown in the browse UI for copy-paste.
type LDAPBrowseEntry struct {
	Kind     string // group | user
	CN       string
	DN       string
	SAM      string // sAMAccountName when present
	MemberOf []LDAPGroupRef
}

// BrowseResultLimit is the max LDAP entries returned per object class search.
const BrowseResultLimit = 50

// AuthenticateLDAP binds as the user and maps groups to a role.
func AuthenticateLDAP(cfg ADConfig, username, password string) (*LDAPIdentity, error) {
	if !cfg.Enabled {
		return nil, fmt.Errorf("directory login disabled")
	}
	if cfg.URL == "" || cfg.BaseDN == "" {
		return nil, fmt.Errorf("directory not configured")
	}
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return nil, fmt.Errorf("invalid credentials")
	}

	timeout := time.Duration(cfg.ConnectTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}

	conn, err := ldap.DialURL(cfg.URL, ldap.DialWithTLSConfig(&tls.Config{
		InsecureSkipVerify: cfg.InsecureTLS, //nolint:gosec // admin-configurable for lab
		MinVersion:         tls.VersionTLS12,
	}))
	if err != nil {
		return nil, fmt.Errorf("ldap connect: %w", err)
	}
	defer conn.Close()
	conn.SetTimeout(timeout)

	if cfg.BindDN != "" {
		if err := conn.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
			return nil, fmt.Errorf("ldap service bind: %w", err)
		}
	}

	filter := cfg.UserFilter
	if filter == "" {
		filter = "(sAMAccountName=%s)"
	}
	if !strings.Contains(filter, "%s") {
		return nil, fmt.Errorf("user_filter must contain %%s")
	}
	filter = fmt.Sprintf(filter, ldap.EscapeFilter(username))

	sr, err := conn.Search(&ldap.SearchRequest{
		BaseDN:     cfg.BaseDN,
		Scope:      ldap.ScopeWholeSubtree,
		Filter:     filter,
		Attributes: []string{"dn", "memberOf", "cn"},
		SizeLimit:  1,
		TimeLimit:  int(timeout.Seconds()),
	})
	if err != nil {
		return nil, fmt.Errorf("ldap search: %w", err)
	}
	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("invalid credentials")
	}
	entry := sr.Entries[0]
	userDN := entry.DN

	if err := conn.Bind(userDN, password); err != nil {
		return nil, fmt.Errorf("invalid credentials")
	}

	groups := entry.GetAttributeValues("memberOf")
	normalized := make([]string, 0, len(groups))
	for _, g := range groups {
		normalized = append(normalized, g)
		if cn := dnCN(g); cn != "" {
			normalized = append(normalized, cn)
		}
	}

	// Role is assigned in the user store by an admin (default: user).
	// Optional AdminGroups only suggest admin on first login.
	role := RoleUser
	if mapLDAPRole(groups, cfg) == RoleAdmin {
		role = RoleAdmin
	}

	return &LDAPIdentity{
		Username: strings.ToLower(username),
		Role:     role,
		Groups:   normalized,
	}, nil
}

// TestLDAPConnect binds with the service account (or anonymous) to verify settings.
func TestLDAPConnect(cfg ADConfig) error {
	conn, err := dialLDAP(cfg)
	if err != nil {
		return err
	}
	defer conn.Close()
	return nil
}

// BrowseLDAP searches groups and/or users under BaseDN for copy-paste of CN/DN.
// kind is "group", "user", or "both". query matches cn / sAMAccountName (substring).
func BrowseLDAP(cfg ADConfig, kind, query string) ([]LDAPBrowseEntry, error) {
	if cfg.URL == "" || cfg.BaseDN == "" {
		return nil, fmt.Errorf("directory not configured (set URL and Base DN under Directory)")
	}
	query = strings.TrimSpace(query)
	if len(query) < 2 {
		return nil, fmt.Errorf("enter at least 2 characters to search")
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		kind = "group"
	}
	if kind != "group" && kind != "user" && kind != "both" {
		return nil, fmt.Errorf("kind must be group, user, or both")
	}

	conn, err := dialLDAP(cfg)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	timeout := time.Duration(cfg.ConnectTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	esc := ldap.EscapeFilter(query)
	nameMatch := fmt.Sprintf("(|(cn=*%s*)(sAMAccountName=*%s*))", esc, esc)

	var out []LDAPBrowseEntry
	search := func(objectKind, filter string) error {
		sr, err := conn.Search(&ldap.SearchRequest{
			BaseDN:     cfg.BaseDN,
			Scope:      ldap.ScopeWholeSubtree,
			Filter:     filter,
			Attributes: []string{"dn", "cn", "sAMAccountName", "memberOf"},
			SizeLimit:  BrowseResultLimit,
			TimeLimit:  int(timeout.Seconds()),
		})
		if err != nil {
			// AD often returns SizeLimitExceeded with a partial result set; use it.
			if sr == nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultSizeLimitExceeded) {
				return fmt.Errorf("ldap search: %w", err)
			}
		}
		for _, e := range sr.Entries {
			cn := e.GetAttributeValue("cn")
			if cn == "" {
				cn = dnCN(e.DN)
			}
			out = append(out, LDAPBrowseEntry{
				Kind:     objectKind,
				CN:       cn,
				DN:       e.DN,
				SAM:      e.GetAttributeValue("sAMAccountName"),
				MemberOf: memberOfRefs(e.GetAttributeValues("memberOf")),
			})
		}
		return nil
	}

	if kind == "group" || kind == "both" {
		filter := fmt.Sprintf("(&(objectClass=group)%s)", nameMatch)
		if err := search("group", filter); err != nil {
			return nil, err
		}
	}
	if kind == "user" || kind == "both" {
		filter := fmt.Sprintf("(&(objectCategory=person)(objectClass=user)%s)", nameMatch)
		if err := search("user", filter); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func dialLDAP(cfg ADConfig) (*ldap.Conn, error) {
	if cfg.URL == "" {
		return nil, fmt.Errorf("url required")
	}
	timeout := time.Duration(cfg.ConnectTimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	conn, err := ldap.DialURL(cfg.URL, ldap.DialWithTLSConfig(&tls.Config{
		InsecureSkipVerify: cfg.InsecureTLS, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
	}))
	if err != nil {
		return nil, fmt.Errorf("ldap connect: %w", err)
	}
	conn.SetTimeout(timeout)
	if cfg.BindDN != "" {
		if err := conn.Bind(cfg.BindDN, cfg.BindPassword); err != nil {
			conn.Close()
			return nil, fmt.Errorf("ldap service bind: %w", err)
		}
	}
	return conn, nil
}

func mapLDAPRole(memberOf []string, cfg ADConfig) string {
	set := map[string]struct{}{}
	for _, g := range memberOf {
		set[strings.ToLower(g)] = struct{}{}
		if cn := dnCN(g); cn != "" {
			set[strings.ToLower(cn)] = struct{}{}
		}
	}
	for _, g := range cfg.AdminGroups {
		if _, ok := set[strings.ToLower(strings.TrimSpace(g))]; ok {
			return RoleAdmin
		}
	}
	for _, g := range cfg.UserGroups {
		if _, ok := set[strings.ToLower(strings.TrimSpace(g))]; ok {
			return RoleUser
		}
	}
	return ""
}

func dnCN(dn string) string {
	parts := strings.Split(dn, ",")
	if len(parts) == 0 {
		return ""
	}
	kv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
	if len(kv) != 2 {
		return ""
	}
	if !strings.EqualFold(kv[0], "CN") {
		return ""
	}
	return kv[1]
}

func memberOfRefs(dns []string) []LDAPGroupRef {
	if len(dns) == 0 {
		return nil
	}
	out := make([]LDAPGroupRef, 0, len(dns))
	for _, dn := range dns {
		dn = strings.TrimSpace(dn)
		if dn == "" {
			continue
		}
		cn := dnCN(dn)
		if cn == "" {
			cn = dn
		}
		out = append(out, LDAPGroupRef{CN: cn, DN: dn})
	}
	return out
}
