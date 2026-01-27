package acme

import "strings"

const (
	IssuerLetsEncrypt = "letsencrypt"
	IssuerAWS         = "aws"
)

// NormalizeIssuer returns letsencrypt or aws, or empty if s is empty.
func NormalizeIssuer(s string) string {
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

// ValidIssuer reports whether name is a known CA issuer id.
func ValidIssuer(name string) bool {
	n := NormalizeIssuer(name)
	return n == IssuerLetsEncrypt || n == IssuerAWS
}
