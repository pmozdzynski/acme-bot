package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"time"

	"filippo.io/age"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Listen        string            `yaml:"listen"`
	Email         string            `yaml:"email"`
	DataDir       string            `yaml:"data_dir"`
	DefaultIssuer string            `yaml:"default_issuer"`
	APIToken      string            `yaml:"api_token"` // main admin Bearer; also becomes a legacy client
	Staging       *bool             `yaml:"staging"`   // deprecated; maps to letsencrypt.staging
	Clients       []Client          `yaml:"clients"`
	LetsEncrypt   LetsEncryptConfig `yaml:"letsencrypt"`
	AWS           AWSConfig         `yaml:"aws"`
	DNS           DNSConfig         `yaml:"dns"`
	Store         StoreConfig       `yaml:"store"`
	Renew         RenewConfig       `yaml:"renew"`
	UI            UIConfig          `yaml:"ui"`
}

// UIConfig is optional web UI / session settings (env overrides preferred).
type UIConfig struct {
	SessionKey             string `yaml:"session_key"`
	BootstrapAdminUser     string `yaml:"bootstrap_admin_user"`
	BootstrapAdminPassword string `yaml:"bootstrap_admin_password"`
	// AllowLocalUserCreate shows Admin → Users "Add local user". Default false
	// (omit or false = hidden). Also enabled by -allow-local-user-create.
	AllowLocalUserCreate bool `yaml:"allow_local_user_create"`
}

type Client struct {
	ID               string   `yaml:"id"`
	Token            string   `yaml:"token"`
	TokenSHA256      string   `yaml:"token_sha256"`
	Issuers          []string `yaml:"issuers"`
	Domains          []string `yaml:"domains"`
	AllowGenerateKey bool     `yaml:"allow_generate_key"`
	AllowDNSWrite    *bool    `yaml:"allow_dns_write"`
}

type LetsEncryptConfig struct {
	Staging bool `yaml:"staging"`
}

type AWSConfig struct {
	Directory   string `yaml:"directory"`
	EndpointARN string `yaml:"endpoint_arn"`
	EABKID      string `yaml:"eab_kid"`
	EABHMACKey  string `yaml:"eab_hmac_key"`
	Region      string `yaml:"region"`
}

// AWSConfigured reports whether AWS ACM ACME enrollment credentials are present.
func (c *Config) AWSConfigured() bool {
	if c == nil {
		return false
	}
	return strings.TrimSpace(c.AWS.Directory) != "" &&
		strings.TrimSpace(c.AWS.EABKID) != "" &&
		strings.TrimSpace(c.AWS.EABHMACKey) != ""
}

type DNSConfig struct {
	// Nameserver is a single update target (legacy). Prefer Nameservers when
	// both BIND masters accept TSIG (dual-master, no zone transfer).
	Nameserver string `yaml:"nameserver"`
	// Nameservers lists every master that must receive the DNS-01 TXT via
	// RFC2136. When set, it wins over Nameserver.
	Nameservers          []string      `yaml:"nameservers"`
	TSIGFile             string        `yaml:"tsig_file"`
	Zone                 string        `yaml:"zone"` // deprecated alias of zone_acme
	ZoneAcme             string        `yaml:"zone_acme"`
	ZoneParent           string        `yaml:"zone_parent"`
	PropagationTimeout   time.Duration `yaml:"propagation_timeout"`
	PollingInterval      time.Duration `yaml:"polling_interval"`
	AWSValidationTimeout time.Duration `yaml:"aws_validation_timeout"`
	Resolvers            []string      `yaml:"resolvers"`
}

// UpdateNameservers returns the BIND hosts that receive RFC2136 updates.
func (d DNSConfig) UpdateNameservers() []string {
	if len(d.Nameservers) > 0 {
		return d.Nameservers
	}
	if d.Nameserver != "" {
		return []string{d.Nameserver}
	}
	return nil
}

type StoreConfig struct {
	KeyRecipients []string `yaml:"key_recipients"`
}

type RenewConfig struct {
	Interval          time.Duration `yaml:"interval"`
	LetsEncryptBefore time.Duration `yaml:"letsencrypt_before"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	c.applyDefaults()
	if err := c.validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyDefaults() {
	if c.Listen == "" {
		c.Listen = "0.0.0.0:8443"
	}
	if c.DataDir == "" {
		c.DataDir = "/var/lib/acme-bot"
	}
	if c.DefaultIssuer == "" {
		c.DefaultIssuer = "aws"
	}
	if c.Staging != nil {
		c.LetsEncrypt.Staging = *c.Staging
	} else if c.LetsEncrypt.Staging == false {
		// keep false unless explicitly set; default staging true when unset in yaml is hard.
	}
	if c.DNS.TSIGFile == "" {
		c.DNS.TSIGFile = "/opt/acme/acme.key"
	}
	if c.DNS.ZoneAcme == "" {
		c.DNS.ZoneAcme = c.DNS.Zone
	}
	if len(c.DNS.Nameservers) == 0 && c.DNS.Nameserver != "" {
		c.DNS.Nameservers = []string{c.DNS.Nameserver}
	}
	if c.DNS.Nameserver == "" && len(c.DNS.Nameservers) > 0 {
		c.DNS.Nameserver = c.DNS.Nameservers[0]
	}
	if c.DNS.PropagationTimeout == 0 {
		c.DNS.PropagationTimeout = 2 * time.Minute
	}
	if c.DNS.PollingInterval == 0 {
		c.DNS.PollingInterval = 5 * time.Second
	}
	if c.DNS.AWSValidationTimeout == 0 {
		c.DNS.AWSValidationTimeout = 72 * time.Hour
	}
	if len(c.DNS.Resolvers) == 0 {
		// Internal recursive DNS may be split-horizon and lack the ACME records,
		// so the pre-check asks the BIND masters directly.
		c.DNS.Resolvers = append([]string(nil), c.DNS.Nameservers...)
	}
	if c.AWS.Region == "" {
		c.AWS.Region = "eu-west-1"
	}
	if c.Renew.Interval == 0 {
		c.Renew.Interval = time.Hour
	}
	if c.Renew.LetsEncryptBefore == 0 {
		c.Renew.LetsEncryptBefore = 14 * 24 * time.Hour
	}
	if len(c.Clients) == 0 && c.APIToken != "" {
		write := true
		c.Clients = []Client{{
			ID:               "legacy",
			Token:            c.APIToken,
			Issuers:          []string{"letsencrypt", "aws"},
			Domains:          []string{"*"},
			AllowGenerateKey: true,
			AllowDNSWrite:    &write,
		}}
	}
	for i := range c.Clients {
		if c.Clients[i].AllowDNSWrite == nil {
			t := true
			c.Clients[i].AllowDNSWrite = &t
		}
		if c.Clients[i].TokenSHA256 == "" && c.Clients[i].Token != "" {
			sum := sha256.Sum256([]byte(c.Clients[i].Token))
			c.Clients[i].TokenSHA256 = hex.EncodeToString(sum[:])
			c.Clients[i].Token = ""
		} else {
			c.Clients[i].TokenSHA256 = strings.ToLower(strings.TrimSpace(c.Clients[i].TokenSHA256))
			c.Clients[i].Token = ""
		}
	}
}

func (c *Config) validate() error {
	if c.Email == "" {
		return fmt.Errorf("email is required")
	}
	if c.DNS.ZoneAcme == "" {
		return fmt.Errorf("dns.zone_acme is required")
	}
	if c.DNS.ZoneParent == "" {
		return fmt.Errorf("dns.zone_parent is required")
	}
	if len(c.DNS.Nameservers) == 0 {
		return fmt.Errorf("dns.nameservers is required")
	}
	if len(c.Clients) == 0 {
		return fmt.Errorf("at least one API client is required")
	}
	seen := map[string]struct{}{}
	hashes := map[string]struct{}{}
	for _, cl := range c.Clients {
		if cl.ID == "" {
			return fmt.Errorf("client id is required")
		}
		if _, ok := seen[cl.ID]; ok {
			return fmt.Errorf("duplicate client id %q", cl.ID)
		}
		seen[cl.ID] = struct{}{}
		if cl.TokenSHA256 == "" {
			return fmt.Errorf("client %q: token or token_sha256 is required", cl.ID)
		}
		if _, ok := hashes[cl.TokenSHA256]; ok {
			return fmt.Errorf("client %q: duplicate token hash", cl.ID)
		}
		hashes[cl.TokenSHA256] = struct{}{}
		if len(cl.Issuers) == 0 {
			return fmt.Errorf("client %q: issuers required", cl.ID)
		}
		if len(cl.Domains) == 0 {
			return fmt.Errorf("client %q: domains required", cl.ID)
		}
	}
	if c.DefaultIssuer != "letsencrypt" && c.DefaultIssuer != "aws" {
		return fmt.Errorf("default_issuer must be letsencrypt or aws")
	}
	var cleaned []string
	for i, r := range c.Store.KeyRecipients {
		r = strings.TrimSpace(r)
		if r == "" || strings.HasPrefix(r, "#") {
			continue
		}
		if _, err := age.ParseX25519Recipient(r); err != nil {
			return fmt.Errorf("store.key_recipients[%d]: %w", i, err)
		}
		cleaned = append(cleaned, r)
	}
	c.Store.KeyRecipients = cleaned
	return nil
}

func (c *Client) DNSWrite() bool {
	return c.AllowDNSWrite == nil || *c.AllowDNSWrite
}
