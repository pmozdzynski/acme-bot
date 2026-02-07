package acme

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"example.com/acme-bot/internal/authstore"
	"example.com/acme-bot/internal/config"
	"example.com/acme-bot/internal/dnsutil"
	"example.com/acme-bot/internal/store"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
)

const (
	prodDirectory    = "https://acme-v02.api.letsencrypt.org/directory"
	stagingDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

type Issuer struct {
	cfg   *config.Config
	store *store.Store
	auth  *authstore.Store // optional; used for external-DNS allowlist flags
}

func NewIssuer(cfg *config.Config, st *store.Store, as *authstore.Store) *Issuer {
	return &Issuer{cfg: cfg, store: st, auth: as}
}

type user struct {
	Email        string
	Registration *registration.Resource
	key          crypto.PrivateKey
}

func (u *user) GetEmail() string                        { return u.Email }
func (u *user) GetRegistration() *registration.Resource { return u.Registration }
func (u *user) GetPrivateKey() crypto.PrivateKey        { return u.key }

// Obtain issues a certificate and age-seals the generated private key.
// caIssuer is letsencrypt or aws (empty defaults to aws / Amazon).
// ageRecipients are on-demand age1… public keys from the request; when empty,
// store.key_recipients from config are used. At least one recipient is required.
// requestedBy is recorded on the certificate metadata (UI user or API token name).
// alias, when set, is reused on the new cert (auto-reissue); empty allocates a short code.
func (i *Issuer) Obtain(caIssuer string, domains []string, ageRecipients []string, requestedBy, alias string) (*store.Certificate, error) {
	caIssuer = NormalizeIssuer(caIssuer)
	if caIssuer == "" {
		caIssuer = NormalizeIssuer(i.cfg.DefaultIssuer)
	}
	if caIssuer == "" {
		caIssuer = IssuerAWS
	}
	if !ValidIssuer(caIssuer) {
		return nil, fmt.Errorf("unknown issuer %q (want letsencrypt or aws)", caIssuer)
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("at least one domain is required")
	}
	for _, d := range domains {
		if strings.TrimSpace(d) == "" {
			return nil, fmt.Errorf("empty domain")
		}
	}
	recipients, err := store.ResolveAgeRecipients(ageRecipients, i.cfg.Store.KeyRecipients)
	if err != nil {
		return nil, fmt.Errorf("age recipients: %w", err)
	}
	if len(recipients) == 0 {
		return nil, fmt.Errorf("age recipients required: set store.key_recipients in config and/or pass age_recipients on the request (age1… public key)")
	}
	if caIssuer == IssuerLetsEncrypt {
		if err := i.ensureChallengeCNAMEs(domains); err != nil {
			log.Printf("ERROR %v", err)
			return nil, err
		}
	}

	client, err := i.clientForIssuer(caIssuer)
	if err != nil {
		return nil, err
	}

	cert, err := client.Certificate.Obtain(certificate.ObtainRequest{
		Domains: domains,
		Bundle:  true,
	})
	if err != nil {
		wrapped := err
		if caIssuer == IssuerLetsEncrypt {
			wrapped = i.wrapDNSObtainErr(domains, fmt.Errorf("obtain certificate: %w", err))
		} else {
			wrapped = fmt.Errorf("obtain certificate (aws): %w", err)
			if strings.Contains(err.Error(), "rejectedIdentifier") || strings.Contains(err.Error(), "No valid domain validation") {
				wrapped = fmt.Errorf("%w\n\nAWS hint: domain is not VALID on the ACM endpoint yet. See %s",
					wrapped, HelpIssueAWSPath)
			}
		}
		log.Printf("ERROR %v", wrapped)
		return nil, wrapped
	}

	return i.store.Save(store.SaveRequest{
		Domains:       domains,
		CertPEM:       leafPEM(cert.Certificate),
		KeyPEM:        string(cert.PrivateKey),
		IssuerPEM:     string(cert.IssuerCertificate),
		NotAfter:      notAfterOf(cert.Certificate),
		ACMEEnv:       i.acmeEnvFor(caIssuer),
		CA:            caIssuer,
		AgeRecipients: recipients,
		RequestedBy:   requestedBy,
		Alias:         alias,
	})
}

// ObtainForCSR issues a certificate for a caller-supplied CSR. The private key
// never reaches the bot, so nothing key-shaped is stored.
// caIssuer is letsencrypt or aws (empty defaults to aws / Amazon).
// alias, when set, is reused on the new cert (auto-reissue); empty allocates a short code.
func (i *Issuer) ObtainForCSR(caIssuer string, csr *x509.CertificateRequest, csrPEM, requestedBy, alias string) (*store.Certificate, error) {
	caIssuer = NormalizeIssuer(caIssuer)
	if caIssuer == "" {
		caIssuer = NormalizeIssuer(i.cfg.DefaultIssuer)
	}
	if caIssuer == "" {
		caIssuer = IssuerAWS
	}
	if !ValidIssuer(caIssuer) {
		return nil, fmt.Errorf("unknown issuer %q (want letsencrypt or aws)", caIssuer)
	}
	if csr == nil {
		return nil, fmt.Errorf("csr is required")
	}
	if caIssuer == IssuerAWS {
		if err := validateCSRForAWS(csr); err != nil {
			log.Printf("ERROR %v", err)
			return nil, err
		}
	}
	domains := certcrypto.ExtractDomainsCSR(csr)
	if len(domains) == 0 {
		return nil, fmt.Errorf("csr has no common name or subject alternative names")
	}
	if caIssuer == IssuerLetsEncrypt {
		if err := i.ensureChallengeCNAMEs(domains); err != nil {
			log.Printf("ERROR %v", err)
			return nil, err
		}
	}

	client, err := i.clientForIssuer(caIssuer)
	if err != nil {
		return nil, err
	}

	cert, err := client.Certificate.ObtainForCSR(certificate.ObtainForCSRRequest{
		CSR:    csr,
		Bundle: true,
	})
	if err != nil {
		wrapped := err
		if caIssuer == IssuerLetsEncrypt {
			wrapped = i.wrapDNSObtainErr(domains, fmt.Errorf("obtain certificate for csr: %w", err))
		} else {
			wrapped = fmt.Errorf("obtain certificate for csr (aws): %w", err)
			if strings.Contains(err.Error(), "rejectedIdentifier") || strings.Contains(err.Error(), "No valid domain validation") {
				wrapped = fmt.Errorf("%w\n\nAWS hint: domain is not VALID on the ACM endpoint yet. See %s",
					wrapped, HelpIssueAWSPath)
			} else if strings.Contains(err.Error(), "certificate: time limit exceeded") {
				wrapped = fmt.Errorf("%w\n\nAWS hint: challenges succeeded but finalize stayed in processing past the wait. Bot generate-key uses EC P-256; this CSR is %s. Endpoint must allow that key type (RSA_2048 / EC_prime256v1 / EC_secp384r1). Retry after rebuild (3m finalize wait), or try a CN-only CSR matching the bot shape. CSR rules: %s",
					wrapped, csrKeyAlgo(csr), HelpCSRAWSPath)
			}
		}
		log.Printf("ERROR %v", wrapped)
		return nil, wrapped
	}

	return i.store.Save(store.SaveRequest{
		Domains:     domains,
		CertPEM:     leafPEM(cert.Certificate),
		IssuerPEM:   string(cert.IssuerCertificate),
		CSRPEM:      csrPEM,
		NotAfter:    notAfterOf(cert.Certificate),
		ACMEEnv:     i.acmeEnvFor(caIssuer),
		CA:          caIssuer,
		RequestedBy: requestedBy,
		Alias:       alias,
	})
}

func (i *Issuer) clientForIssuer(caIssuer string) (*lego.Client, error) {
	switch caIssuer {
	case IssuerAWS:
		return i.newAWSClient()
	case IssuerLetsEncrypt:
		return i.newClient()
	default:
		return nil, fmt.Errorf("unknown issuer %q", caIssuer)
	}
}

// acmeEnvFor returns the Let's Encrypt environment label for meta/revoke.
// AWS certs leave ACMEEnv empty; CA carries the authority.
func (i *Issuer) acmeEnvFor(caIssuer string) string {
	if caIssuer == IssuerAWS {
		return ""
	}
	if i.cfg.LetsEncrypt.Staging {
		return "staging"
	}
	return "production"
}

// newAWSClient builds a lego client for AWS ACM ACME (EAB, no DNS-01).
// Domains must already be PRE_APPROVED on the ACM endpoint (validation CNAME).
func (i *Issuer) newAWSClient() (*lego.Client, error) {
	if !i.cfg.AWSConfigured() {
		return nil, fmt.Errorf("aws issuer not configured: set aws.directory, aws.eab_kid, and aws.eab_hmac_key")
	}
	u, err := i.loadOrCreateAWSUser()
	if err != nil {
		return nil, err
	}
	legoCfg := lego.NewConfig(u)
	legoCfg.CADirURL = strings.TrimSpace(i.cfg.AWS.Directory)
	legoCfg.Certificate.KeyType = certcrypto.EC256
	// AWS ACM ACME finalize can take up to ~2 minutes; lego's default is 30s
	// and surfaces as "certificate: time limit exceeded" after challenges succeed.
	legoCfg.Certificate.Timeout = 3 * time.Minute
	if legoCfg.HTTPClient != nil && legoCfg.HTTPClient.Timeout < 3*time.Minute {
		legoCfg.HTTPClient.Timeout = 3 * time.Minute
	}
	client, err := lego.NewClient(legoCfg)
	if err != nil {
		return nil, fmt.Errorf("lego aws client: %w", err)
	}
	if u.Registration == nil {
		reg, err := client.Registration.RegisterWithExternalAccountBinding(registration.RegisterEABOptions{
			TermsOfServiceAgreed: true,
			Kid:                  strings.TrimSpace(i.cfg.AWS.EABKID),
			HmacEncoded:          strings.TrimSpace(i.cfg.AWS.EABHMACKey),
		})
		if err != nil {
			return nil, fmt.Errorf("aws acme register (EAB): %w", err)
		}
		u.Registration = reg
		if err := i.saveAWSRegistration(reg); err != nil {
			return nil, err
		}
	}
	return client, nil
}

func (i *Issuer) awsAccountDir() string {
	return i.store.AccountDir("aws")
}

func (i *Issuer) loadOrCreateAWSUser() (*user, error) {
	dir := i.awsAccountDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dir, "account.key")
	regPath := filepath.Join(dir, "registration.json")

	var privateKey crypto.PrivateKey
	if b, err := os.ReadFile(keyPath); err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("invalid aws account key PEM")
		}
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse aws account key: %w", err)
		}
		privateKey = key
	} else if os.IsNotExist(err) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
			return nil, err
		}
		privateKey = key
	} else {
		return nil, err
	}

	u := &user{Email: i.cfg.Email, key: privateKey}
	if b, err := os.ReadFile(regPath); err == nil {
		var reg registration.Resource
		if err := jsonUnmarshal(b, &reg); err != nil {
			return nil, err
		}
		u.Registration = &reg
	}
	return u, nil
}

func (i *Issuer) saveAWSRegistration(reg *registration.Resource) error {
	b, err := jsonMarshal(reg)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(i.awsAccountDir(), "registration.json"), b, 0o600)
}

// Revoke asks the issuing CA to revoke the certificate (ACME).
// ca is letsencrypt or aws (empty = letsencrypt). For Let's Encrypt, acmeEnv is
// "staging" or "production"; empty uses the current config staging flag.
func (i *Issuer) Revoke(certPEM, ca, acmeEnv string) error {
	certPEM = strings.TrimSpace(certPEM)
	if certPEM == "" {
		return fmt.Errorf("certificate PEM required")
	}
	ca = NormalizeIssuer(ca)
	if ca == "" {
		ca = IssuerLetsEncrypt
	}
	if ca == IssuerAWS {
		client, err := i.newAWSClient()
		if err != nil {
			return err
		}
		if err := client.Certificate.Revoke([]byte(certPEM)); err != nil {
			return fmt.Errorf("aws revoke: %w", err)
		}
		return nil
	}
	staging := i.cfg.LetsEncrypt.Staging
	switch strings.ToLower(strings.TrimSpace(acmeEnv)) {
	case "staging":
		staging = true
	case "production":
		staging = false
	}
	client, err := i.newClientFor(staging, false)
	if err != nil {
		return err
	}
	if err := client.Certificate.Revoke([]byte(certPEM)); err != nil {
		return fmt.Errorf("letsencrypt revoke: %w", err)
	}
	return nil
}

// ensureChallengeCNAMEs requires challenge CNAMEs into zone_acme.
//
//   - Names under zone_acme (including the apex): no CNAME needed; the bot
//     writes TXT directly in that zone via TSIG.
//   - Other names under zone_parent: checked via configured ACME BIND resolvers
//     (parent _acme-challenge CNAME published in the parent zone).
//   - Names on an allowlist with ExternalDNS: checked via Admin-configured
//     external resolvers (dns_check.json), falling back to /etc/resolv.conf.
//   - Other external names: pre-check skipped (tick External DNS on the allowlist).
func (i *Issuer) ensureChallengeCNAMEs(domains []string) error {
	internal := i.cfg.DNS.Resolvers
	if len(internal) == 0 {
		internal = i.cfg.DNS.UpdateNameservers()
	}
	timeout := 10 * time.Second
	parent := i.cfg.DNS.ZoneParent
	acme := i.cfg.DNS.ZoneAcme
	var missing []string
	for _, d := range domains {
		name, target := dnsutil.ChallengeCNAME(d, parent, acme)
		rec := dnsutil.ChallengeCNAMERecord(d, parent, acme)

		var resolvers []string
		var via string
		switch {
		case dnsutil.InParentZone(d, acme):
			// Apex or name under the ACME zone itself: Present writes TXT here.
			log.Printf("DNS-01: skip CNAME pre-check for %s (under %s; TXT via TSIG)", d, acme)
			continue
		case dnsutil.InParentZone(d, parent):
			resolvers = internal
			via = "ACME BIND resolvers"
		default:
			ext := false
			if i.auth != nil {
				var err error
				ext, err = i.auth.DomainUsesExternalDNS(d)
				if err != nil {
					return err
				}
			}
			if !ext {
				log.Printf("WARN skip CNAME pre-check for %s (not under %s; enable \"Externally managed DNS\" on the allowlist)", d, parent)
				continue
			}
			var err error
			resolvers, via, err = i.externalCheckResolvers()
			if err != nil {
				return fmt.Errorf("external DNS CNAME check for %s: %w", d, err)
			}
		}

		if len(resolvers) > 0 && dnsutil.CNAMEMatches(name, target, resolvers, timeout) {
			continue
		}
		got, err := dnsutil.LookupCNAME(name, resolvers, timeout)
		if got != "" {
			missing = append(missing, fmt.Sprintf("%s  (via %s: points to %s; expected %s)", rec, via, got, target))
		} else if err != nil {
			missing = append(missing, fmt.Sprintf("%s  (via %s: %v)", rec, via, err))
		} else {
			missing = append(missing, fmt.Sprintf("%s  (via %s: not found)", rec, via))
		}
	}
	if len(missing) == 0 {
		return nil
	}
	return fmt.Errorf("missing or wrong DNS CNAME before issue - add these, wait for propagation, then retry:\n%s\n\nFor names in your parent zone: publish the CNAME there, not under %s.\nFor external names: Admin → Certificate access → tick \"Externally managed DNS\" on the allowlist and set External DNS resolvers (e.g. 192.0.2.53). TXT is still written only under %s via TSIG.",
		strings.Join(missing, "\n"), acme, acme)
}

func (i *Issuer) externalCheckResolvers() (resolvers []string, via string, err error) {
	if i.auth != nil {
		configured, e := i.auth.ExternalResolvers()
		if e != nil {
			return nil, "", e
		}
		if len(configured) > 0 {
			return configured, "Admin external DNS resolvers", nil
		}
	}
	sys, e := dnsutil.SystemResolvers()
	if e != nil {
		return nil, "", fmt.Errorf("no Admin external DNS resolvers configured, and /etc/resolv.conf unusable: %w", e)
	}
	return sys, "host/Podman resolvers (/etc/resolv.conf)", nil
}

func (i *Issuer) wrapDNSObtainErr(domains []string, err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if !strings.Contains(msg, "REFUSED") &&
		!strings.Contains(msg, "presenting token") &&
		!strings.Contains(msg, "dnsupdate") {
		return err
	}
	var lines []string
	for _, d := range domains {
		lines = append(lines, dnsutil.ChallengeCNAMERecord(d, i.cfg.DNS.ZoneParent, i.cfg.DNS.ZoneAcme))
	}
	return fmt.Errorf("%w\n\nDNS hint: lego must follow these CNAMEs before writing TXT under %s. If the CNAME already exists, set External DNS resolvers under Certificate access (internal recursive DNS, e.g. 192.0.2.53) so the bot can see it; ACME BIND alone often cannot. Publish if missing, then retry:\n%s",
		err, i.cfg.DNS.ZoneAcme, strings.Join(lines, "\n"))
}

// bindResolvers are the ACME BIND nodes used for RFC2136 updates and TXT
// propagation checks.
func (i *Issuer) bindResolvers() []string {
	resolvers := i.cfg.DNS.Resolvers
	if len(resolvers) == 0 {
		resolvers = i.cfg.DNS.UpdateNameservers()
	}
	return append([]string(nil), resolvers...)
}

// cnameFollowResolvers is what lego uses in GetChallengeInfo to follow
// _acme-challenge CNAMEs before Present. External resolvers must come
// first: ACME BIND often cannot recurse foreign zones, so without them lego
// tries to UPDATE _acme-challenge.example.com on BIND and gets REFUSED.
// TXT propagation still uses bindResolvers only (see dns01ChallengeOptions).
func (i *Issuer) cnameFollowResolvers(bind []string) []string {
	ext, via, err := i.externalCheckResolvers()
	if err != nil || len(ext) == 0 {
		return bind
	}
	out := make([]string, 0, len(ext)+len(bind))
	out = append(out, ext...)
	out = append(out, bind...)
	log.Printf("DNS-01 CNAME follow: %v (%s) then ACME BIND %v", ext, via, bind)
	return out
}

func (i *Issuer) dns01ChallengeOptions(bind []string) []dns01.ChallengeOption {
	follow := i.cnameFollowResolvers(bind)
	timeout := 10 * time.Second
	return []dns01.ChallengeOption{
		dns01.AddRecursiveNameservers(follow),
		dns01.DisableAuthoritativeNssPropagationRequirement(),
		// Do not use RecursiveNSsPropagationRequirement: follow may include
		// resolvers that cannot see acme.example.com TXT records.
		dns01.WrapPreCheck(func(_, fqdn, value string, _ dns01.PreCheckFunc) (bool, error) {
			return txtVisibleOnAll(fqdn, value, bind, timeout)
		}),
		dns01.AddDNSTimeout(30 * time.Second),
	}
}

func txtVisibleOnAll(fqdn, value string, resolvers []string, timeout time.Duration) (bool, error) {
	if len(resolvers) == 0 {
		return false, fmt.Errorf("no ACME BIND resolvers for TXT pre-check")
	}
	for _, r := range resolvers {
		if !dnsutil.TXTContains(fqdn, value, []string{r}, timeout) {
			return false, fmt.Errorf("TXT not yet on %s for %s", r, fqdn)
		}
	}
	return true, nil
}

// newClient builds a registered lego client with the DNS-01 provider attached.
func (i *Issuer) newClient() (*lego.Client, error) {
	return i.newClientFor(i.cfg.LetsEncrypt.Staging, true)
}

func (i *Issuer) newClientFor(staging, withDNS bool) (*lego.Client, error) {
	u, err := i.loadOrCreateUserFor(staging)
	if err != nil {
		return nil, err
	}

	legoCfg := lego.NewConfig(u)
	if staging {
		legoCfg.CADirURL = stagingDirectory
	} else {
		legoCfg.CADirURL = prodDirectory
	}
	legoCfg.Certificate.KeyType = certcrypto.EC256

	client, err := lego.NewClient(legoCfg)
	if err != nil {
		return nil, fmt.Errorf("lego client: %w", err)
	}

	if u.Registration == nil {
		reg, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("acme register: %w", err)
		}
		u.Registration = reg
		if err := i.saveRegistrationFor(staging, reg); err != nil {
			return nil, err
		}
	}

	if !withDNS {
		return client, nil
	}

	provider, err := newMultiDNSProvider(i.cfg)
	if err != nil {
		return nil, err
	}
	bind := i.bindResolvers()
	// Skip lego's public authoritative-NS check (internal hosts often cannot
	// reach the public nameservers). Follow challenge CNAMEs via Admin/host resolvers
	// when configured; confirm TXT only on the BIND nodes we update.
	opts := i.dns01ChallengeOptions(bind)
	if err := client.Challenge.SetDNS01Provider(provider, opts...); err != nil {
		return nil, fmt.Errorf("set dns01 provider: %w", err)
	}
	return client, nil
}

func csrKeyAlgo(csr *x509.CertificateRequest) string {
	if csr == nil || csr.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		return "unknown key type"
	}
	return csr.PublicKeyAlgorithm.String()
}

func notAfterOf(certPEM []byte) time.Time {
	if block, _ := pem.Decode(certPEM); block != nil {
		if parsed, err := x509.ParseCertificate(block.Bytes); err == nil {
			return parsed.NotAfter
		}
	}
	return time.Now().UTC().Add(90 * 24 * time.Hour)
}

// accountDirFor picks the ACME account for one CA environment. Reusing a
// staging registration against production fails, because the account URL in
// registration.json only exists on the CA that issued it.
func (i *Issuer) accountDirFor(staging bool) string {
	if !staging {
		return i.store.AccountDir("letsencrypt-production")
	}
	// Deployments predating this split kept their staging account directly
	// under account/; keep using it so they do not re-register.
	legacy := i.store.LegacyAccountDir()
	if _, err := os.Stat(filepath.Join(legacy, "account.key")); err == nil {
		return legacy
	}
	return i.store.AccountDir("letsencrypt-staging")
}

func (i *Issuer) loadOrCreateUser() (*user, error) {
	return i.loadOrCreateUserFor(i.cfg.LetsEncrypt.Staging)
}

func (i *Issuer) loadOrCreateUserFor(staging bool) (*user, error) {
	dir := i.accountDirFor(staging)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dir, "account.key")
	regPath := filepath.Join(dir, "registration.json")

	var privateKey crypto.PrivateKey
	if b, err := os.ReadFile(keyPath); err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, fmt.Errorf("invalid account key PEM")
		}
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse account key: %w", err)
		}
		privateKey = key
	} else if os.IsNotExist(err) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			return nil, err
		}
		pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
		if err := os.WriteFile(keyPath, pemBytes, 0o600); err != nil {
			return nil, err
		}
		privateKey = key
	} else {
		return nil, err
	}

	u := &user{Email: i.cfg.Email, key: privateKey}
	if b, err := os.ReadFile(regPath); err == nil {
		var reg registration.Resource
		if err := jsonUnmarshal(b, &reg); err != nil {
			return nil, err
		}
		u.Registration = &reg
	}
	return u, nil
}

func (i *Issuer) saveRegistration(reg *registration.Resource) error {
	return i.saveRegistrationFor(i.cfg.LetsEncrypt.Staging, reg)
}

func (i *Issuer) saveRegistrationFor(staging bool, reg *registration.Resource) error {
	b, err := jsonMarshal(reg)
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(i.accountDirFor(staging), "registration.json"), b, 0o600)
}
