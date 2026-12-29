package acme

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"log"
	"strings"
)

// leafPEM returns just the first certificate in a PEM bundle. lego is called
// with Bundle: true, so the "certificate" it hands back already carries the
// issuer chain; storing it whole would duplicate the chain in fullchain.pem.
func leafPEM(bundle []byte) string {
	rest := bundle
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			return string(pem.EncodeToMemory(block))
		}
	}
	return string(bundle)
}

// ParseCSR decodes a PEM certificate request and verifies its self-signature.
// A CSR the caller cannot sign is a CSR whose key they do not hold.
func ParseCSR(csrPEM string) (*x509.CertificateRequest, error) {
	block, _ := pem.Decode([]byte(csrPEM))
	if block == nil {
		return nil, fmt.Errorf("csr is not valid PEM")
	}
	if !strings.Contains(block.Type, "CERTIFICATE REQUEST") {
		return nil, fmt.Errorf("expected a CERTIFICATE REQUEST block, got %q", block.Type)
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		if strings.Contains(err.Error(), "invalid ECDSA parameters") {
			return nil, fmt.Errorf("this CSR uses an EC key in a format that is not supported. The openssl included with macOS creates such keys. " +
				"Create a new key with this command, then a new CSR from it:\n\n" +
				"openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out your-domain.key")
		}
		return nil, fmt.Errorf("parse csr: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("csr signature: %w", err)
	}
	if err := checkSANs(csr); err != nil {
		return nil, err
	}
	return csr, nil
}

// checkSANs rejects a CSR that names nothing at all. A CSR carrying only a
// commonName is allowed through: the bot does not rewrite the CSR. Let's Encrypt
// promotes the CN via identifier.FromCSR (proven end-to-end). Appliances that
// can only emit "/C=../ST=../L=../O=../CN=.." depend on this. AWS ACM ACME
// has stricter rules - see validateCSRForAWS.
func checkSANs(csr *x509.CertificateRequest) error {
	cn := strings.TrimSpace(csr.Subject.CommonName)
	if len(csr.DNSNames) == 0 && cn == "" {
		return fmt.Errorf("csr names no hosts: it has neither a common name nor " +
			"subjectAltName DNS entries")
	}
	if len(csr.DNSNames) == 0 {
		log.Printf("csr for %q has no subjectAltName; Let's Encrypt will use the common name", cn)
	}
	return nil
}

// validateCSRForAWS rejects CSRs that AWS ACM ACME will not issue for.
// Proven constraints:
//   - subjectAltName DNS is required (even if equal to CN)
//   - subject DN must be CN-only (C=/O=/L=/… cause finalize unauthorized)
//
// Let's Encrypt accepts both CN-only-without-SAN and C=GB subjects.
// Operators: open HelpCSRAWSPath in the UI (markdown is embedded in the image).
func validateCSRForAWS(csr *x509.CertificateRequest) error {
	if csr == nil {
		return fmt.Errorf("csr is required")
	}
	cn := strings.TrimSpace(csr.Subject.CommonName)
	if len(csr.DNSNames) == 0 {
		return fmt.Errorf("AWS ACM ACME requires a subjectAltName (SAN) on the CSR "+
			"(even if it is the same DNS name as the CN). This CSR has CN=%q and no SAN. "+
			"Regenerate with e.g. openssl -addext \"subjectAltName=DNS:%s\", or issue with "+
			"Let's Encrypt which accepts CN-only. Details: %s",
			cn, fallbackSANHint(cn), HelpCSRAWSPath)
	}
	if extras := subjectExtraDNAttrs(csr.Subject); len(extras) > 0 {
		return fmt.Errorf("AWS ACM ACME requires a CN-only subject DN on the CSR "+
			"(no C=, O=, L=, ST=, OU=, …). This CSR also has %s. "+
			"Regenerate with -subj \"/CN=%s\" -addext \"subjectAltName=DNS:%s\", "+
			"or issue with Let's Encrypt which accepts extra DN attributes. Details: %s",
			strings.Join(extras, ", "), fallbackSANHint(cn), fallbackSANHint(cn), HelpCSRAWSPath)
	}
	return nil
}

// subjectExtraDNAttrs lists non-CN distinguished-name attributes present on n.
func subjectExtraDNAttrs(n pkix.Name) []string {
	var extras []string
	appendJoined := func(label string, vals []string) {
		if len(vals) == 0 {
			return
		}
		extras = append(extras, label+"="+strings.Join(vals, "+"))
	}
	appendJoined("C", n.Country)
	appendJoined("O", n.Organization)
	appendJoined("OU", n.OrganizationalUnit)
	appendJoined("L", n.Locality)
	appendJoined("ST", n.Province)
	appendJoined("STREET", n.StreetAddress)
	appendJoined("POSTALCODE", n.PostalCode)
	if s := strings.TrimSpace(n.SerialNumber); s != "" {
		extras = append(extras, "SERIALNUMBER="+s)
	}
	return extras
}

func fallbackSANHint(cn string) string {
	if cn != "" {
		return cn
	}
	return "app.example.com"
}
