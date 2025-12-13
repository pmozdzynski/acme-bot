package dnsutil

import (
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func FQDN(name string) string {
	name = strings.TrimSpace(strings.ToLower(name))
	if name == "" {
		return ""
	}
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

func Bare(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// ChallengeCNAME returns the parent-zone _acme-challenge name and the
// acme.example.com target. The bot never writes this record; it is published in the parent zone by its owner.
func ChallengeCNAME(domain, parentZone, acmeZone string) (name, target string) {
	d := Bare(strings.TrimPrefix(Bare(domain), "*."))
	parent := Bare(parentZone)
	acme := Bare(acmeZone)
	name = "_acme-challenge." + d
	label := strings.TrimSuffix(d, "."+parent)
	if label == "" || label == d && d == parent {
		label = "apex"
	}
	target = label + "." + acme
	return name, target
}

// ChallengeCNAMERecord is a one-line BIND-style CNAME the operator must publish.
func ChallengeCNAMERecord(domain, parentZone, acmeZone string) string {
	name, target := ChallengeCNAME(domain, parentZone, acmeZone)
	return name + ".  IN  CNAME  " + target + "."
}

func LookupCNAME(name string, resolvers []string, timeout time.Duration) (string, error) {
	msg, err := exchange(name, dns.TypeCNAME, resolvers, timeout)
	if err != nil {
		return "", err
	}
	for _, rr := range msg.Answer {
		if c, ok := rr.(*dns.CNAME); ok {
			return Bare(c.Target), nil
		}
	}
	return "", fmt.Errorf("no CNAME for %s", name)
}

func LookupTXT(name string, resolvers []string, timeout time.Duration) ([]string, error) {
	msg, err := exchange(name, dns.TypeTXT, resolvers, timeout)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, rr := range msg.Answer {
		if t, ok := rr.(*dns.TXT); ok {
			out = append(out, strings.Join(t.Txt, ""))
		}
	}
	return out, nil
}

func CNAMEMatches(name, want string, resolvers []string, timeout time.Duration) bool {
	got, err := LookupCNAME(name, resolvers, timeout)
	if err != nil {
		return false
	}
	return Bare(got) == Bare(want)
}

func TXTContains(name, want string, resolvers []string, timeout time.Duration) bool {
	vals, err := LookupTXT(name, resolvers, timeout)
	if err != nil {
		return false
	}
	for _, v := range vals {
		if v == want {
			return true
		}
	}
	return false
}

func exchange(name string, qtype uint16, resolvers []string, timeout time.Duration) (*dns.Msg, error) {
	if timeout == 0 {
		timeout = 10 * time.Second
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = true
	var last error
	c := &dns.Client{Timeout: timeout, Net: "udp"}
	for _, r := range resolvers {
		host := r
		if _, _, err := net.SplitHostPort(host); err != nil {
			host = net.JoinHostPort(host, "53")
		}
		in, _, err := c.Exchange(m, host)
		if err != nil {
			last = err
			continue
		}
		if in == nil {
			last = fmt.Errorf("empty DNS response from %s", host)
			continue
		}
		return in, nil
	}
	if last == nil {
		last = fmt.Errorf("no resolvers configured")
	}
	return nil, last
}
