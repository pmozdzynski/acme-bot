package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/go-acme/lego/v4/certcrypto"
)

func testCSR(t *testing.T, cn string, sans ...string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn},
		DNSNames: sans,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

func TestParseCSRExtractsNames(t *testing.T) {
	csrPEM := testCSR(t, "portal.svc.example.com", "portal.svc.example.com", "svc.example.com")
	csr, err := ParseCSR(csrPEM)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	got := certcrypto.ExtractDomainsCSR(csr)
	if len(got) != 2 {
		t.Fatalf("expected 2 names, got %v", got)
	}
}

func TestParseCSRRejectsGarbage(t *testing.T) {
	if _, err := ParseCSR("not a pem"); err == nil {
		t.Fatal("expected error for non-PEM input")
	}
}

// Appliances that only expose /C=/ST=/L=/O=/CN= produce these, and the CA
// decides whether to promote the common name.
func TestParseCSRAcceptsCommonNameOnly(t *testing.T) {
	csr, err := ParseCSR(testCSR(t, "portal.svc.example.com"))
	if err != nil {
		t.Fatalf("CN-only CSR must be accepted: %v", err)
	}
	if got := certcrypto.ExtractDomainsCSR(csr); len(got) != 1 || got[0] != "portal.svc.example.com" {
		t.Fatalf("expected the common name as the single domain, got %v", got)
	}
}

// A CSR with SANs and no CN at all is valid for Let's Encrypt.
func TestParseCSRAcceptsEmptyCommonName(t *testing.T) {
	if _, err := ParseCSR(testCSR(t, "", "portal.svc.example.com")); err != nil {
		t.Fatalf("SAN-only CSR must be accepted: %v", err)
	}
}

func TestLeafPEMTakesFirstCertificateOnly(t *testing.T) {
	bundle := []byte(
		"-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n" +
			"-----BEGIN CERTIFICATE-----\nWFla\n-----END CERTIFICATE-----\n")
	got := leafPEM(bundle)
	if n := strings.Count(got, "BEGIN CERTIFICATE"); n != 1 {
		t.Fatalf("expected 1 certificate, got %d", n)
	}
	if !strings.Contains(got, "QUJD") {
		t.Errorf("expected the first certificate, got %q", got)
	}
}

func TestLeafPEMPassesThroughSingleCert(t *testing.T) {
	single := []byte("-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n")
	if n := strings.Count(leafPEM(single), "BEGIN CERTIFICATE"); n != 1 {
		t.Error("a single-certificate bundle must survive unchanged")
	}
}

func TestParseCSRRejectsNamelessCSR(t *testing.T) {
	_, err := ParseCSR(testCSR(t, ""))
	if err == nil || !strings.Contains(err.Error(), "names no hosts") {
		t.Fatalf("expected a no-names error, got %v", err)
	}
}

// A certificate PEM must not be accepted where a CSR is expected.
func TestParseCSRRejectsWrongBlockType(t *testing.T) {
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")})
	_, err := ParseCSR(string(block))
	if err == nil || !strings.Contains(err.Error(), "CERTIFICATE REQUEST") {
		t.Fatalf("expected block type error, got %v", err)
	}
}

func TestParseCSRRejectsBrokenSignature(t *testing.T) {
	csrPEM := testCSR(t, "portal.svc.example.com")
	block, _ := pem.Decode([]byte(csrPEM))
	// Flip a byte inside the signed body so CheckSignature fails.
	block.Bytes[len(block.Bytes)-1] ^= 0xff
	tampered := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: block.Bytes}))
	if _, err := ParseCSR(tampered); err == nil {
		t.Fatal("expected signature verification to fail")
	}
}

func TestValidateCSRForAWSRejectsNoSAN(t *testing.T) {
	csr, err := ParseCSR(testCSR(t, "intranet.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	err = validateCSRForAWS(csr)
	if err == nil {
		t.Fatal("expected AWS to reject CSR without SAN")
	}
	if !strings.Contains(err.Error(), "subjectAltName") {
		t.Fatalf("expected SAN hint in error, got %v", err)
	}
	if !strings.Contains(err.Error(), HelpCSRAWSPath) {
		t.Fatalf("expected help path %s in error, got %v", HelpCSRAWSPath, err)
	}
}

func TestValidateCSRForAWSAcceptsCNOnlySubjectWithSAN(t *testing.T) {
	csr, err := ParseCSR(testCSR(t, "intranet.example.com", "intranet.example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if err := validateCSRForAWS(csr); err != nil {
		t.Fatalf("CN subject + SAN must be accepted for AWS: %v", err)
	}
}

func TestValidateCSRForAWSRejectsCountryInSubject(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{
			Country:    []string{"GB"},
			CommonName: "intranet.example.com",
		},
		DNSNames: []string{"intranet.example.com"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	pemCSR := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	csr, err := ParseCSR(pemCSR)
	if err != nil {
		t.Fatal(err)
	}
	err = validateCSRForAWS(csr)
	if err == nil {
		t.Fatal("expected AWS to reject C=GB in subject")
	}
	if !strings.Contains(err.Error(), "CN-only") && !strings.Contains(err.Error(), "C=GB") {
		t.Fatalf("expected CN-only / C=GB hint, got %v", err)
	}
}
