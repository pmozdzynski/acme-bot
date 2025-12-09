package config

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The shipped example is the file operators copy, so it must stay loadable.
func TestExampleConfigLoads(t *testing.T) {
	c, err := Load(filepath.Join("..", "..", "configs", "config.example.yaml"))
	if err != nil {
		t.Fatalf("load example config: %v", err)
	}
	if !c.LetsEncrypt.Staging {
		t.Error("example config must stay on Let's Encrypt staging")
	}
	if len(c.Clients) != 1 || c.Clients[0].ID != "svc-ops" {
		t.Fatalf("unexpected clients: %+v", c.Clients)
	}
	if c.Clients[0].Token != "" {
		t.Error("plaintext token must not survive loading")
	}
	if c.DNS.ZoneAcme != "acme.example.com" || c.DNS.ZoneParent != "example.com" {
		t.Errorf("zones: acme=%q parent=%q", c.DNS.ZoneAcme, c.DNS.ZoneParent)
	}
	if c.DNS.AWSValidationTimeout != 72*time.Hour {
		t.Errorf("aws_validation_timeout: %v", c.DNS.AWSValidationTimeout)
	}
	got := c.DNS.UpdateNameservers()
	want := []string{
		"192.0.2.10:53",
		"192.0.2.11:53",
		"198.51.100.10:53",
		"198.51.100.11:53",
	}
	if !slices.Equal(got, want) {
		t.Errorf("nameservers: %v", got)
	}
	// The CA may query any authoritative node, so the pre-check must cover every host that was written to.
	if !slices.Equal(c.DNS.Resolvers, got) {
		t.Errorf("resolvers must cover every write target: %v", c.DNS.Resolvers)
	}
}

func testDNS() DNSConfig {
	return DNSConfig{
		ZoneAcme:    "acme.example.com",
		ZoneParent:  "example.com",
		Nameservers: []string{"203.0.113.10:53", "203.0.113.20:53"},
	}
}

// DNS settings are site-specific, so there are no defaults to fall back on.
func TestDNSSettingsRequired(t *testing.T) {
	for name, clear := range map[string]func(*DNSConfig){
		"dns.zone_acme":   func(d *DNSConfig) { d.ZoneAcme = "" },
		"dns.zone_parent": func(d *DNSConfig) { d.ZoneParent = "" },
		"dns.nameservers": func(d *DNSConfig) { d.Nameservers = nil },
	} {
		c := &Config{Email: "a@b.c", APIToken: "secret", DNS: testDNS()}
		clear(&c.DNS)
		c.applyDefaults()
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s missing: got %v", name, err)
		}
	}
}

func TestNameserverLegacyBecomesList(t *testing.T) {
	c := &Config{Email: "a@b.c", APIToken: "secret", DNS: DNSConfig{Nameserver: "127.0.0.1:53"}}
	c.applyDefaults()
	got := c.DNS.UpdateNameservers()
	if len(got) != 1 || got[0] != "127.0.0.1:53" {
		t.Fatalf("expected single legacy nameserver, got %v", got)
	}
}

// Internal recursive DNS may be split-horizon, so the pre-check must fall back
// to the masters rather than any recursive resolver.
func TestResolversDefaultToMasters(t *testing.T) {
	c := &Config{Email: "a@b.c", APIToken: "secret", DNS: testDNS()}
	c.applyDefaults()
	if len(c.DNS.Resolvers) != 2 || c.DNS.Resolvers[0] != "203.0.113.10:53" {
		t.Fatalf("resolvers: %v", c.DNS.Resolvers)
	}
	c.DNS.Resolvers[0] = "mutated"
	if c.DNS.Nameservers[0] == "mutated" {
		t.Error("resolvers must not alias nameservers")
	}
}

func TestLegacyAPITokenBecomesClient(t *testing.T) {
	c := &Config{Email: "a@b.c", APIToken: "secret", DNS: testDNS()}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(c.Clients) != 1 || c.Clients[0].ID != "legacy" {
		t.Fatalf("expected one legacy client, got %+v", c.Clients)
	}
	if c.Clients[0].TokenSHA256 == "" || c.Clients[0].Token != "" {
		t.Error("legacy token should be hashed and cleared")
	}
}
