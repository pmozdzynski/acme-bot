package authstore

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"example.com/acme-bot/internal/auth"
)

const (
	IssuerLetsEncrypt = "letsencrypt"
	IssuerAWS         = "aws"
)

// NormalizeIssuers cleans and validates issuer ids. Empty input means both
// (returned as [letsencrypt, aws]).
func NormalizeIssuers(in []string) ([]string, error) {
	if len(in) == 0 {
		return []string{IssuerLetsEncrypt, IssuerAWS}, nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, raw := range in {
		n := normalizeIssuerName(raw)
		if n == "" {
			continue
		}
		if n != IssuerLetsEncrypt && n != IssuerAWS {
			return nil, fmt.Errorf("unknown issuer %q (want letsencrypt or aws)", raw)
		}
		if _, ok := seen[n]; ok {
			continue
		}
		seen[n] = struct{}{}
		out = append(out, n)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one issuer required")
	}
	return out, nil
}

func normalizeIssuerName(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return ""
	case IssuerLetsEncrypt, "le":
		return IssuerLetsEncrypt
	case IssuerAWS, "amazon", "acm":
		return IssuerAWS
	default:
		return strings.ToLower(strings.TrimSpace(s))
	}
}

func issuerInList(list []string, name string) bool {
	for _, i := range list {
		if i == name {
			return true
		}
	}
	return false
}

// ZoneIssuers returns the effective issuer allowlist for a zone.
func ZoneIssuers(z Zone) []string {
	if len(z.Issuers) == 0 {
		return []string{IssuerLetsEncrypt, IssuerAWS}
	}
	return append([]string(nil), z.Issuers...)
}

// GetIssuerSettings loads auth/issuer.json.
func (s *Store) GetIssuerSettings() (IssuerSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadIssuerSettings()
}

// SaveIssuerSettings persists the global default issuer override.
func (s *Store) SaveIssuerSettings(cfg IssuerSettings) error {
	def := normalizeIssuerName(cfg.DefaultIssuer)
	if def != "" && def != IssuerLetsEncrypt && def != IssuerAWS {
		return fmt.Errorf("default_issuer must be letsencrypt, aws, or empty")
	}
	cfg.DefaultIssuer = def
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.writeJSON(filepath.Join(s.dir, "issuer.json"), cfg)
}

func (s *Store) loadIssuerSettings() (IssuerSettings, error) {
	var cfg IssuerSettings
	path := filepath.Join(s.dir, "issuer.json")
	if err := s.readJSON(path, &cfg); err != nil {
		if os.IsNotExist(err) {
			return IssuerSettings{}, nil
		}
		return IssuerSettings{}, err
	}
	return cfg, nil
}

// AllowedIssuersForZones returns the union of issuers across the given zones.
// Empty zoneIDs with admin=true yields both; with admin=false yields empty.
func (s *Store) AllowedIssuersForZones(zoneIDs []string, admin bool) ([]string, error) {
	if admin && len(zoneIDs) == 0 {
		return []string{IssuerAWS, IssuerLetsEncrypt}, nil
	}
	zones, err := s.ListZones()
	if err != nil {
		return nil, err
	}
	byID := map[string]Zone{}
	for _, z := range zones {
		byID[z.ID] = z
	}
	seen := map[string]struct{}{}
	var out []string
	for _, id := range zoneIDs {
		z, ok := byID[id]
		if !ok {
			continue
		}
		for _, iss := range ZoneIssuers(z) {
			if _, ok := seen[iss]; ok {
				continue
			}
			seen[iss] = struct{}{}
			out = append(out, iss)
		}
	}
	return out, nil
}

// ResolveIssuer picks the CA for an issue request.
//
// Order: explicit request → matching zone DefaultIssuer → admin issuer.json →
// config.yaml default. The chosen issuer must be in allowed.
func ResolveIssuer(requested string, allowed []string, domains []string, zones []Zone, adminDefault, configDefault string) (string, error) {
	req := normalizeIssuerName(requested)
	if len(allowed) == 0 {
		return "", fmt.Errorf("no issuers allowed")
	}

	pick := func(name string) (string, error) {
		name = normalizeIssuerName(name)
		if name == "" {
			return "", fmt.Errorf("issuer required")
		}
		if !issuerInList(allowed, name) {
			return "", fmt.Errorf("issuer %q not allowed for this token/allowlist", name)
		}
		return name, nil
	}

	if req != "" {
		return pick(req)
	}

	// Profile default: among zones that cover all domains, prefer a single
	// consistent DefaultIssuer.
	if len(domains) > 0 && len(zones) > 0 {
		var found []string
		for _, z := range zones {
			if z.DefaultIssuer == "" {
				continue
			}
			if !auth.AllowDomainsPatterns(z.Domains, domains) {
				continue
			}
			if !issuerInList(ZoneIssuers(z), normalizeIssuerName(z.DefaultIssuer)) {
				continue
			}
			found = append(found, normalizeIssuerName(z.DefaultIssuer))
		}
		if len(found) > 0 {
			allSame := true
			for _, f := range found[1:] {
				if f != found[0] {
					allSame = false
					break
				}
			}
			if allSame {
				return pick(found[0])
			}
		}
	}

	if d := normalizeIssuerName(adminDefault); d != "" {
		return pick(d)
	}
	if d := normalizeIssuerName(configDefault); d != "" {
		return pick(d)
	}
	return pick(allowed[0])
}

// FilterAWSConfigured drops aws from the list when AWS is not configured.
func FilterAWSConfigured(issuers []string, awsOK bool) []string {
	if awsOK {
		return PreferIssuerOrder(issuers)
	}
	var out []string
	for _, i := range issuers {
		if i != IssuerAWS {
			out = append(out, i)
		}
	}
	return PreferIssuerOrder(out)
}

// PreferIssuerOrder puts aws before letsencrypt for Issue UI (left = Amazon).
func PreferIssuerOrder(issuers []string) []string {
	if len(issuers) < 2 {
		return issuers
	}
	var aws, le, rest []string
	for _, i := range issuers {
		switch i {
		case IssuerAWS:
			aws = append(aws, i)
		case IssuerLetsEncrypt:
			le = append(le, i)
		default:
			rest = append(rest, i)
		}
	}
	out := make([]string, 0, len(issuers))
	out = append(out, aws...)
	out = append(out, le...)
	out = append(out, rest...)
	return out
}
