package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"

	"example.com/acme-bot/internal/config"
)

type Registry struct {
	byHash map[string]*config.Client
}

func New(clients []config.Client) *Registry {
	r := &Registry{byHash: make(map[string]*config.Client, len(clients))}
	for i := range clients {
		c := &clients[i]
		r.byHash[c.TokenSHA256] = c
	}
	return r
}

func (r *Registry) LookupBearer(header string) (*config.Client, error) {
	if !strings.HasPrefix(header, "Bearer ") {
		return nil, fmt.Errorf("unauthorized")
	}
	token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	if token == "" {
		return nil, fmt.Errorf("unauthorized")
	}
	sum := sha256.Sum256([]byte(token))
	h := hex.EncodeToString(sum[:])
	c, ok := r.byHash[h]
	if !ok {
		return nil, fmt.Errorf("unauthorized")
	}
	if subtle.ConstantTimeCompare([]byte(c.TokenSHA256), []byte(h)) != 1 {
		return nil, fmt.Errorf("unauthorized")
	}
	return c, nil
}

func (r *Registry) ByID(id string) *config.Client {
	for _, c := range r.byHash {
		if c.ID == id {
			return c
		}
	}
	return nil
}

func AllowIssuer(c *config.Client, issuer string) bool {
	for _, i := range c.Issuers {
		if i == issuer {
			return true
		}
	}
	return false
}

func AllowDomains(c *config.Client, domains []string) error {
	for _, d := range domains {
		if !MatchDomainList(c.Domains, d) {
			return fmt.Errorf("client %q is not allowed to request %q", c.ID, d)
		}
	}
	return nil
}

// AllowDomainsPatterns reports whether every domain matches at least one pattern.
func AllowDomainsPatterns(patterns, domains []string) bool {
	for _, d := range domains {
		if !MatchDomainList(patterns, d) {
			return false
		}
	}
	return len(domains) > 0
}

func MatchDomainList(patterns []string, name string) bool {
	for _, p := range patterns {
		if matchOne(p, name) {
			return true
		}
	}
	return false
}

func matchOne(pattern, name string) bool {
	pattern = NormalizeName(pattern)
	name = NormalizeName(name)
	if pattern == "*" {
		return true
	}

	patWildcard := strings.HasPrefix(pattern, "*.")
	reqWildcard := strings.HasPrefix(name, "*.")

	// A grant for an exact name must never authorise a wildcard certificate
	// for that name: *.foo covers hosts that foo itself does not.
	if reqWildcard && !patWildcard {
		return false
	}
	if !patWildcard {
		return pattern == name
	}

	base := strings.TrimPrefix(pattern, "*.")
	host := strings.TrimPrefix(name, "*.")
	return host == base || strings.HasSuffix(host, "."+base)
}

func NormalizeName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.TrimSuffix(s, ".")
}
