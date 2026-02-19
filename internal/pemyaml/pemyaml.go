package pemyaml

import (
	"strings"
	"unicode"
)

// FullchainVarName builds an Ansible-style variable name from the cert's
// primary domain (preferred) or alias, e.g. nginx_tls_intranet_example_com_fullchain.
func FullchainVarName(domains []string, alias string) string {
	base := ""
	if len(domains) > 0 {
		base = strings.TrimSpace(domains[0])
	}
	if base == "" {
		base = strings.TrimSpace(alias)
	}
	if base == "" {
		base = "certificate"
	}
	return "nginx_tls_" + slugifyIdent(base) + "_fullchain"
}

// AsYAML wraps a PEM blob as an Ansible literal block (| + 2-space indent).
func AsYAML(varName, pem string) string {
	varName = strings.TrimSpace(varName)
	if varName == "" {
		varName = "pem"
	}
	pem = strings.TrimSpace(pem)
	pem = strings.ReplaceAll(pem, "\r\n", "\n")
	pem = strings.TrimRight(pem, "\n")

	var b strings.Builder
	b.WriteString(varName)
	b.WriteString(": |\n")
	if pem == "" {
		return b.String()
	}
	for _, line := range strings.Split(pem, "\n") {
		b.WriteString("  ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

// FullchainYAML is AsYAML(FullchainVarName(...), fullchainPEM).
func FullchainYAML(domains []string, alias, fullchainPEM string) string {
	return AsYAML(FullchainVarName(domains, alias), fullchainPEM)
}

func slugifyIdent(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastUnderscore := false
	for _, r := range s {
		switch {
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
			lastUnderscore = false
		case r == '.' || r == '-' || r == '_' || unicode.IsSpace(r):
			if b.Len() > 0 && !lastUnderscore {
				b.WriteByte('_')
				lastUnderscore = true
			}
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "certificate"
	}
	return out
}
