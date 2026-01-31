package acme

import (
	"fmt"
	"strings"
	"time"

	"example.com/acme-bot/internal/config"
	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns/rfc2136"
)

// multiDNSProvider fans out DNS-01 Present/CleanUp to every BIND master.
// Needed when the ACME zone has several masters with no AXFR between them.
type multiDNSProvider struct {
	providers []challenge.Provider
	targets   []string
	timeout   time.Duration
	interval  time.Duration
}

func newMultiDNSProvider(cfg *config.Config) (challenge.Provider, error) {
	targets := cfg.DNS.UpdateNameservers()
	if len(targets) == 0 {
		return nil, fmt.Errorf("dns: no nameservers configured")
	}
	if len(targets) == 1 {
		return newRFC2136(cfg, targets[0])
	}

	providers := make([]challenge.Provider, 0, len(targets))
	for _, ns := range targets {
		p, err := newRFC2136(cfg, ns)
		if err != nil {
			return nil, fmt.Errorf("dns provider %s: %w", ns, err)
		}
		providers = append(providers, p)
	}
	return &multiDNSProvider{
		providers: providers,
		targets:   targets,
		timeout:   cfg.DNS.PropagationTimeout,
		interval:  cfg.DNS.PollingInterval,
	}, nil
}

func newRFC2136(cfg *config.Config, nameserver string) (*rfc2136.DNSProvider, error) {
	return rfc2136.NewDNSProviderConfig(&rfc2136.Config{
		Nameserver:         nameserver,
		TSIGFile:           cfg.DNS.TSIGFile,
		PropagationTimeout: cfg.DNS.PropagationTimeout,
		PollingInterval:    cfg.DNS.PollingInterval,
		TTL:                120,
	})
}

func (m *multiDNSProvider) Present(domain, token, keyAuth string) error {
	var presented []challenge.Provider
	for i, p := range m.providers {
		if err := p.Present(domain, token, keyAuth); err != nil {
			for j := len(presented) - 1; j >= 0; j-- {
				_ = presented[j].CleanUp(domain, token, keyAuth)
			}
			return fmt.Errorf("%s: %w", m.targets[i], err)
		}
		presented = append(presented, p)
	}
	return nil
}

func (m *multiDNSProvider) CleanUp(domain, token, keyAuth string) error {
	var errs []string
	for i, p := range m.providers {
		if err := p.CleanUp(domain, token, keyAuth); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", m.targets[i], err))
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("cleanup: %s", strings.Join(errs, "; "))
	}
	return nil
}

func (m *multiDNSProvider) Timeout() (timeout, interval time.Duration) {
	return m.timeout, m.interval
}
