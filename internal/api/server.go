package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"example.com/acme-bot/internal/acme"
	"example.com/acme-bot/internal/audit"
	"example.com/acme-bot/internal/auth"
	"example.com/acme-bot/internal/authstore"
	"example.com/acme-bot/internal/config"
	"example.com/acme-bot/internal/pemyaml"
	"example.com/acme-bot/internal/store"
	"example.com/acme-bot/internal/ui"
	"github.com/go-acme/lego/v4/certcrypto"
)

type ctxKey int

const apiPrincipalKey ctxKey = 1

// APIPrincipal is set by Bearer middleware for /v1 routes.
type APIPrincipal struct {
	Admin   bool
	ZoneIDs []string
	Name    string
}

type Server struct {
	cfg    *config.Config
	store  *store.Store
	issuer *acme.Issuer
	auth   *authstore.Store
	audit  *audit.Logger
	ui     *ui.UI
	mux    *http.ServeMux
}

func New(cfg *config.Config, st *store.Store, issuer *acme.Issuer, as *authstore.Store, web *ui.UI, al *audit.Logger) *Server {
	s := &Server{cfg: cfg, store: st, issuer: issuer, auth: as, audit: al, ui: web, mux: http.NewServeMux()}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		switch {
		case path == "/", path == "":
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		case path == "/healthz",
			path == "/login", path == "/logout",
			strings.HasPrefix(path, "/static/"),
			strings.HasPrefix(path, "/ui"):
			s.mux.ServeHTTP(w, r)
			return
		case strings.HasPrefix(path, "/v1/"):
			s.apiAuth(s.mux).ServeHTTP(w, r)
			return
		default:
			writeErr(w, http.StatusNotFound, "not found")
		}
	})
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /v1/certs", s.handleListCerts)
	s.mux.HandleFunc("POST /v1/certs", s.handleIssueCert)
	s.mux.HandleFunc("GET /v1/certs/{id}", s.handleGetCert)
	s.mux.HandleFunc("GET /v1/certs/{id}/export", s.handleExportCert)
	s.mux.HandleFunc("POST /v1/certs/{id}/reissue", s.handleReissueCert)
	if s.ui != nil {
		s.ui.Mount(s.mux)
	}
}

func (s *Server) apiAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authz := r.Header.Get("Authorization")
		if !strings.HasPrefix(authz, "Bearer ") {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		token := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if token == "" {
			writeErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		// Main YAML api_token = admin (all zones).
		if s.cfg.APIToken != "" && token == s.cfg.APIToken {
			ctx := context.WithValue(r.Context(), apiPrincipalKey, &APIPrincipal{Admin: true, Name: "api_token"})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		if s.auth != nil {
			if tok, err := s.auth.LookupToken(token); err == nil {
				ctx := context.WithValue(r.Context(), apiPrincipalKey, &APIPrincipal{
					Admin:   false,
					ZoneIDs: append([]string(nil), tok.ZoneIDs...),
					Name:    tok.Name,
				})
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}

		// Empty api_token historically disabled auth; keep that only when no token configured.
		if s.cfg.APIToken == "" {
			ctx := context.WithValue(r.Context(), apiPrincipalKey, &APIPrincipal{Admin: true, Name: "open"})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}

		writeErr(w, http.StatusUnauthorized, "unauthorized")
	})
}

func principal(r *http.Request) *APIPrincipal {
	p, _ := r.Context().Value(apiPrincipalKey).(*APIPrincipal)
	return p
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"staging": s.cfg.LetsEncrypt.Staging,
		"zone":    s.cfg.DNS.ZoneAcme,
		"time":    time.Now().UTC(),
	})
}

type issueRequest struct {
	Issuer        string   `json:"issuer"` // letsencrypt | aws; empty → default_issuer
	Domains       []string `json:"domains"`
	CSR           string   `json:"csr"`
	AgeRecipients []string `json:"age_recipients"` // age1… public keys; optional if store.key_recipients set
}

func (s *Server) handleIssueCert(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	var req issueRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	var cert *store.Certificate
	var err error
	var domains []string
	if strings.TrimSpace(req.CSR) != "" {
		csr, parseErr := acme.ParseCSR(req.CSR)
		if parseErr != nil {
			writeErr(w, http.StatusBadRequest, parseErr.Error())
			return
		}
		domains = certcrypto.ExtractDomainsCSR(csr)
		if len(req.Domains) > 0 {
			if mismatch := compareDomains(req.Domains, domains); mismatch != "" {
				writeErr(w, http.StatusBadRequest, mismatch)
				return
			}
		}
		if err := s.authorizeDomains(p, domains); err != nil {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
		if err := s.rejectDuplicateDomainSet(domains); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		cert, err = s.issuer.ObtainForCSR(req.Issuer, csr, req.CSR, p.Name, "")
	} else {
		if len(req.Domains) == 0 {
			writeErr(w, http.StatusBadRequest, "domains or csr required")
			return
		}
		domains = req.Domains
		if err := s.authorizeDomains(p, domains); err != nil {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
		if err := s.rejectDuplicateDomainSet(domains); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		cert, err = s.issuer.Obtain(req.Issuer, req.Domains, req.AgeRecipients, p.Name, "")
	}
	if err != nil {
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "age recipients") {
			status = http.StatusBadRequest
		}
		writeErr(w, status, err.Error())
		return
	}
	s.audit.LogHTTP(r, p.Name, "cert.issue", "api", map[string]any{
		"cert_id": cert.ID, "domains": cert.Domains, "has_key": cert.HasKey, "acme_env": cert.ACMEEnv,
		"alias": cert.Alias,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":           cert.ID,
		"alias":        cert.Alias,
		"domains":      cert.Domains,
		"has_key":      cert.HasKey,
		"key_sealed":   cert.KeySealed,
		"requested_by": cert.RequestedBy,
		"issued_at":    cert.IssuedAt,
		"expires_at":   cert.ExpiresAt,
		"export_url":   "/v1/certs/" + cert.Alias + "/export",
	})
}

func (s *Server) authorizeDomains(p *APIPrincipal, domains []string) error {
	if p.Admin {
		return nil
	}
	patterns, err := s.auth.DomainsForZoneIDs(p.ZoneIDs)
	if err != nil {
		return err
	}
	if !auth.AllowDomainsPatterns(patterns, domains) {
		return fmt.Errorf("domains not allowed for this token")
	}
	return nil
}

func (s *Server) rejectDuplicateDomainSet(domains []string) error {
	existing, err := s.store.FindActiveExactDomainSet(domains)
	if err != nil {
		return err
	}
	if existing == nil {
		return nil
	}
	return fmt.Errorf("active certificate with the same name set already exists (%s); overlapping SANs on a different set are still allowed", existing.ID)
}

func compareDomains(claimed, inCSR []string) string {
	norm := func(in []string) map[string]struct{} {
		out := make(map[string]struct{}, len(in))
		for _, d := range in {
			out[strings.ToLower(strings.TrimSpace(d))] = struct{}{}
		}
		return out
	}
	a, b := norm(claimed), norm(inCSR)
	if len(a) != len(b) {
		return fmt.Sprintf("domains %v do not match csr %v", claimed, inCSR)
	}
	for d := range a {
		if _, ok := b[d]; !ok {
			return fmt.Sprintf("domain %q is not present in the csr %v", d, inCSR)
		}
	}
	return ""
}

func (s *Server) handleListCerts(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	list, err := s.store.List()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !p.Admin {
		patterns, err := s.auth.DomainsForZoneIDs(p.ZoneIDs)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		filtered := list[:0]
		for _, c := range list {
			if certDomainsAllowed(c.Domains, patterns) {
				filtered = append(filtered, c)
			}
		}
		list = filtered
	}
	type item struct {
		ID          string    `json:"id"`
		Alias       string    `json:"alias"`
		Domains     []string  `json:"domains"`
		HasKey      bool      `json:"has_key"`
		KeySealed   bool      `json:"key_sealed"`
		RequestedBy string    `json:"requested_by,omitempty"`
		IssuedAt    time.Time `json:"issued_at"`
		ExpiresAt   time.Time `json:"expires_at"`
	}
	out := make([]item, 0, len(list))
	for _, c := range list {
		out = append(out, item{ID: c.ID, Alias: c.Alias, Domains: c.Domains, HasKey: c.HasKey, KeySealed: c.KeySealed, RequestedBy: c.RequestedBy, IssuedAt: c.IssuedAt, ExpiresAt: c.ExpiresAt})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleGetCert(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id := r.PathValue("id")
	c, err := s.store.Resolve(id, false)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if err := s.authorizeCert(p, c); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":           c.ID,
		"alias":        c.Alias,
		"domains":      c.Domains,
		"has_key":      c.HasKey,
		"key_sealed":   c.KeySealed,
		"requested_by": c.RequestedBy,
		"issued_at":    c.IssuedAt,
		"expires_at":   c.ExpiresAt,
		"export_url":   "/v1/certs/" + c.Alias + "/export",
	})
}

func (s *Server) handleExportCert(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id := r.PathValue("id")
	c, err := s.store.Resolve(id, true)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if err := s.authorizeCert(p, c); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	s.audit.LogHTTP(r, p.Name, "cert.export", "api", map[string]any{
		"cert_id": c.ID, "alias": c.Alias, "domains": c.Domains,
	})
	fullchain := c.CertPEM + c.IssuerPEM
	out := map[string]any{
		"id":             c.ID,
		"alias":          c.Alias,
		"domains":        c.Domains,
		"has_key":        c.HasKey,
		"key_sealed":     c.KeySealed,
		"issued_at":      c.IssuedAt,
		"expires_at":     c.ExpiresAt,
		"certificate":    c.CertPEM, // leaf only
		"issuer":         c.IssuerPEM,
		"fullchain":      fullchain,
		"fullchain_yaml": pemyaml.FullchainYAML(c.Domains, c.Alias, fullchain), // Ansible | block; no private key
	}
	if c.KeyAgePEM != "" {
		out["private_key_age"] = c.KeyAgePEM
	} else if c.KeyPEM != "" {
		// Legacy certs issued before age sealing.
		out["private_key"] = c.KeyPEM
	}
	if c.CSRPEM != "" {
		out["csr"] = c.CSRPEM
	}
	writeJSON(w, http.StatusOK, out)
}

type reissueRequest struct {
	CSR       string `json:"csr"`
	RevokeOld bool   `json:"revoke_old"`
}

// handleReissueCert issues a new leaf for an existing cert, preserving alias.
// Optional body.csr replaces the stored CSR (same domain set required).
// revoke_old is admin-only (config api_token); scoped tokens cannot revoke at the CA.
func (s *Server) handleReissueCert(w http.ResponseWriter, r *http.Request) {
	p := principal(r)
	if p == nil {
		writeErr(w, http.StatusUnauthorized, "unauthorized")
		return
	}
	id := r.PathValue("id")
	c, err := s.store.Resolve(id, true)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	if err := s.authorizeCert(p, c); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}

	var req reissueRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	newCSRPEM := strings.TrimSpace(req.CSR)
	if req.RevokeOld && !p.Admin {
		writeErr(w, http.StatusForbidden, "only admin tokens can revoke the previous certificate at the CA")
		return
	}
	if newCSRPEM == "" && !c.HasKey && !c.HasCSR {
		writeErr(w, http.StatusBadRequest, "certificate has no key or stored CSR to reissue")
		return
	}

	var newCert *store.Certificate
	csrRotated := false
	switch {
	case newCSRPEM != "":
		parsed, parseErr := acme.ParseCSR(newCSRPEM)
		if parseErr != nil {
			writeErr(w, http.StatusBadRequest, parseErr.Error())
			return
		}
		csrDomains := certcrypto.ExtractDomainsCSR(parsed)
		if store.DomainSetKey(csrDomains) != store.DomainSetKey(c.Domains) {
			writeErr(w, http.StatusBadRequest, "new CSR name set must match the existing certificate domains")
			return
		}
		if err := s.authorizeDomains(p, csrDomains); err != nil {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
		newCert, err = s.issuer.ObtainForCSR(c.CA, parsed, newCSRPEM, p.Name, c.Alias)
		csrRotated = true
	case c.HasKey:
		newCert, err = s.issuer.Obtain(c.CA, c.Domains, c.AgeRecipients, p.Name, c.Alias)
	case c.CSRPEM != "":
		parsed, parseErr := acme.ParseCSR(c.CSRPEM)
		if parseErr != nil {
			writeErr(w, http.StatusBadRequest, parseErr.Error())
			return
		}
		newCert, err = s.issuer.ObtainForCSR(c.CA, parsed, c.CSRPEM, p.Name, c.Alias)
	default:
		writeErr(w, http.StatusBadRequest, "certificate has no key or stored CSR to reissue")
		return
	}
	if err != nil {
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "age recipients") {
			status = http.StatusBadRequest
		}
		writeErr(w, status, err.Error())
		return
	}

	if notes := strings.TrimSpace(c.Notes); notes != "" {
		if nerr := s.store.SetNotes(newCert.ID, notes); nerr != nil {
			s.audit.LogHTTP(r, p.Name, "cert.reissue", "api", map[string]any{
				"cert_id": newCert.ID, "replaced_id": c.ID, "notes_copy_error": nerr.Error(),
			})
		}
	}

	revoked := false
	if req.RevokeOld {
		if rerr := s.issuer.Revoke(c.CertPEM, c.CA, c.ACMEEnv); rerr != nil {
			s.audit.LogHTTP(r, p.Name, "cert.reissue", "api", map[string]any{
				"cert_id": newCert.ID, "replaced_id": c.ID, "domains": newCert.Domains,
				"ca": c.CA, "revoke_old": true, "revoke_error": rerr.Error(),
				"alias": newCert.Alias, "csr_rotated": csrRotated,
			})
			writeJSON(w, http.StatusCreated, map[string]any{
				"id":           newCert.ID,
				"alias":        newCert.Alias,
				"domains":      newCert.Domains,
				"has_key":      newCert.HasKey,
				"key_sealed":   newCert.KeySealed,
				"requested_by": newCert.RequestedBy,
				"issued_at":    newCert.IssuedAt,
				"expires_at":   newCert.ExpiresAt,
				"export_url":   "/v1/certs/" + newCert.Alias + "/export",
				"replaced_id":  c.ID,
				"csr_rotated":  csrRotated,
				"revoke_old":   true,
				"warning":      "reissued but revoke of previous cert failed: " + rerr.Error(),
			})
			return
		}
		revoked = true
	}
	if derr := s.store.Delete(c.ID); derr != nil {
		s.audit.LogHTTP(r, p.Name, "cert.reissue", "api", map[string]any{
			"cert_id": newCert.ID, "replaced_id": c.ID, "domains": newCert.Domains,
			"ca": c.CA, "revoke_old": revoked, "local_delete": false, "error": derr.Error(),
			"alias": newCert.Alias, "csr_rotated": csrRotated,
		})
		writeJSON(w, http.StatusCreated, map[string]any{
			"id":           newCert.ID,
			"alias":        newCert.Alias,
			"domains":      newCert.Domains,
			"has_key":      newCert.HasKey,
			"key_sealed":   newCert.KeySealed,
			"requested_by": newCert.RequestedBy,
			"issued_at":    newCert.IssuedAt,
			"expires_at":   newCert.ExpiresAt,
			"export_url":   "/v1/certs/" + newCert.Alias + "/export",
			"replaced_id":  c.ID,
			"csr_rotated":  csrRotated,
			"revoke_old":   revoked,
			"warning":      "reissued but failed to delete previous local record",
		})
		return
	}

	s.audit.LogHTTP(r, p.Name, "cert.reissue", "api", map[string]any{
		"cert_id": newCert.ID, "replaced_id": c.ID, "domains": newCert.Domains,
		"ca": c.CA, "acme_env": newCert.ACMEEnv, "revoke_old": revoked,
		"alias": newCert.Alias, "csr_rotated": csrRotated,
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":           newCert.ID,
		"alias":        newCert.Alias,
		"domains":      newCert.Domains,
		"has_key":      newCert.HasKey,
		"key_sealed":   newCert.KeySealed,
		"requested_by": newCert.RequestedBy,
		"issued_at":    newCert.IssuedAt,
		"expires_at":   newCert.ExpiresAt,
		"export_url":   "/v1/certs/" + newCert.Alias + "/export",
		"replaced_id":  c.ID,
		"csr_rotated":  csrRotated,
		"revoke_old":   revoked,
	})
}

func (s *Server) authorizeCert(p *APIPrincipal, c *store.Certificate) error {
	if p.Admin {
		return nil
	}
	patterns, err := s.auth.DomainsForZoneIDs(p.ZoneIDs)
	if err != nil {
		return err
	}
	if !certDomainsAllowed(c.Domains, patterns) {
		return fmt.Errorf("forbidden")
	}
	return nil
}

func certDomainsAllowed(domains, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	for _, d := range domains {
		if !auth.MatchDomainList(patterns, d) {
			return false
		}
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
