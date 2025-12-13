package dnsutil

import (
	"bufio"
	"fmt"
	"os"
	"strings"
)

// SystemResolvers returns nameserver IPs from /etc/resolv.conf (host/Podman DNS).
// Suitable for looking up externally managed challenge CNAMEs when ACME BIND
// masters do not recurse for foreign zones.
func SystemResolvers() ([]string, error) {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		ns := strings.TrimSpace(fields[1])
		if ns == "" {
			continue
		}
		out = append(out, ns)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no nameserver entries in /etc/resolv.conf")
	}
	return out, nil
}

// InParentZone reports whether domain is under parentZone (or is the apex).
func InParentZone(domain, parentZone string) bool {
	d := Bare(strings.TrimPrefix(Bare(domain), "*."))
	p := Bare(parentZone)
	if d == "" || p == "" {
		return false
	}
	return d == p || strings.HasSuffix(d, "."+p)
}
