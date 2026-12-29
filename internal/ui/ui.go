package ui

import (
	"crypto/rand"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"fmt"
	"html"
	"html/template"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"example.com/acme-bot/internal/acme"
	"example.com/acme-bot/internal/audit"
	"example.com/acme-bot/internal/auth"
	"example.com/acme-bot/internal/authstore"
	"example.com/acme-bot/internal/config"
	"example.com/acme-bot/internal/dnsutil"
	"example.com/acme-bot/internal/notify"
	"example.com/acme-bot/internal/pemyaml"
	"example.com/acme-bot/internal/store"
	"github.com/go-acme/lego/v4/certcrypto"
	"github.com/gorilla/sessions"
)

//go:embed templates/*.html static/*
var assets embed.FS

const sessionName = "acme-bot-session"

type SessionUser struct {
	Username string
	Role     string
	Kind     string // local | ad
	Groups   []string
	IsAdmin  bool
}

type Flash struct {
	Type    string
	Msg     string        // plain text (logging / tests)
	MsgHTML template.HTML // escaped message; known help paths are <a> links
}

type page struct {
	Title     string
	Nav       string
	AdminTab  string
	User      *SessionUser
	CSRF      string
	Flash     *Flash
	ADEnabled bool
	// CanBrowseDirectory: hardcoded username allowlist (see canBrowseDirectory).
	CanBrowseDirectory bool
	Certs              []certListItem
	Cert               *store.Certificate
	AutoReissue        string   // due date or status for cert detail
	NotifyEmails       []string // resolved allowlist contacts for cert detail
	Export             *exportView
	Zones              []authstore.Zone
	EditZone           *authstore.Zone            // prefilled when editing an allowlist
	UserZones          map[string]map[string]bool // username -> allowlist id -> assigned
	ExampleTarget      string                     // CNAME target shown in the Issue help for your-domain.com
	AllowedDomains     []string                   // effective domain patterns for Issue page
	AgeRecipients      string                     // prefilled age1… lines for Issue form
	Users              []authstore.User
	AdminCount         int // enabled admins; used to hide Delete on the last admin
	Tokens             []authstore.APIToken
	EditToken          *authstore.APIToken
	AD                 authstore.ADConfig
	NewToken           string
	BrowseQuery        string
	BrowseKind         string
	BrowseResults      []authstore.LDAPBrowseEntry
	DNSCheck           authstore.DNSCheckConfig
	Renew              authstore.RenewConfig
	RenewYAMLBefore    string // display fallback from config.yaml
	Email              authstore.EmailConfig
	EmailTokenSet      bool   // true when a server token is stored (never echoed)
	TestTo             string // prefilled test recipient
	// Issuer selection (Issue + Certificate access admin).
	AllowedIssuers       []string
	SelectedIssuer       string // preselected on Issue form
	IssuerSettings       authstore.IssuerSettings
	ConfigDefaultIssuer  string
	AWSConfigured        bool
	EditZoneIssuers      map[string]bool // checkbox state when editing an allowlist
	HelpHTML             template.HTML   // rendered markdown help pages
	AllowLocalUserCreate bool            // Admin → Users "Add local user" form
	AWSLifetimeLabel     string          // Amazon ACME issuer hover hint
	LELifetimeLabel      string          // Let's Encrypt issuer hover hint (includes until date while scheduled)
	// Admin → Events
	Events        []eventRow
	EventsFilter  string // cert | all
	EventsPage    int
	EventsPrev    int // -1 if none
	EventsNext    int // -1 if none
	EventsHasMore bool
}

type eventRow struct {
	Time    string
	Action  string
	Label   string
	Actor   string
	Via     string
	Summary string
	IP      string
}

// Hardcoded Directory browse allowlist (usernames, case-insensitive).
var directoryBrowseUsers = []string{"admin"}

type exportView struct {
	Leaf          string // certificate only (no chain)
	Fullchain     string
	FullchainYAML string // Ansible | block (2-space indent); fullchain only
	KeyAge        string // armored age ciphertext
	Key           string // legacy plaintext only
}

// certListItem is one row on the Certificates table.
type certListItem struct {
	store.Certificate
	DomainsTop   []string // first 3 SANs
	DomainsMore  []string // remaining SANs (next line)
	AutoReissue  string   // date or status for the renew-before window
	NotifyEmails []string // resolved from matching allowlists
}

type UI struct {
	cfg    *config.Config
	certs  *store.Store
	issuer *acme.Issuer
	auth   *authstore.Store
	audit  *audit.Logger
	notify *notify.Service
	store  *sessions.CookieStore
	tmpl   *template.Template
	static http.Handler
}

func New(cfg *config.Config, certs *store.Store, issuer *acme.Issuer, as *authstore.Store, al *audit.Logger, n *notify.Service) (*UI, error) {
	key := strings.TrimSpace(os.Getenv("ACME_BOT_SESSION_KEY"))
	if key == "" {
		key = strings.TrimSpace(cfg.UI.SessionKey)
	}
	if key == "" {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		key = hex.EncodeToString(b)
	}
	for len(key) < 32 {
		key += key
	}
	cs := sessions.NewCookieStore([]byte(key[:32]), []byte(key[:32]))
	cs.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   12 * 3600,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   true,
	}

	tmpl, err := template.ParseFS(assets, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("parse templates: %w", err)
	}
	staticFS, err := fs.Sub(assets, "static")
	if err != nil {
		return nil, err
	}
	return &UI{
		cfg:    cfg,
		certs:  certs,
		issuer: issuer,
		auth:   as,
		audit:  al,
		notify: n,
		store:  cs,
		tmpl:   tmpl,
		static: http.FileServer(http.FS(staticFS)),
	}, nil
}

func (u *UI) Mount(mux *http.ServeMux) {
	mux.Handle("GET /static/", http.StripPrefix("/static/", u.static))
	mux.Handle("HEAD /static/", http.StripPrefix("/static/", u.static))
	mux.HandleFunc("GET /login", u.handleLoginGet)
	mux.HandleFunc("POST /login", u.handleLoginPost)
	mux.HandleFunc("POST /logout", u.handleLogout)

	mux.HandleFunc("GET /ui", u.requireUser(u.handleCerts))
	mux.HandleFunc("GET /ui/", u.requireUser(u.handleCerts))
	mux.HandleFunc("GET /ui/issue", u.requireUser(u.handleIssueGet))
	mux.HandleFunc("POST /ui/issue", u.requireUser(u.handleIssuePost))
	mux.HandleFunc("GET /ui/help/csr-aws", u.requireUser(u.handleHelpCSRAWS))
	mux.HandleFunc("GET /ui/help/issue-aws", u.requireUser(u.handleHelpIssueAWS))
	mux.HandleFunc("GET /ui/help/issue-le", u.requireUser(u.handleHelpIssueLE))
	mux.HandleFunc("GET /ui/help/generate-key", u.requireUser(u.handleHelpGenerateKey))
	mux.HandleFunc("GET /ui/help/api", u.requireUser(u.handleHelpAPI))
	mux.HandleFunc("GET /ui/pem-yaml", u.requireUser(u.handlePEMYAMLGet))
	mux.HandleFunc("GET /ui/certs/{id}", u.requireUser(u.handleCertDetail))
	mux.HandleFunc("GET /ui/certs/{id}/export", u.requireUser(u.handleCertExport))
	mux.HandleFunc("GET /ui/certs/{id}/zip", u.requireUser(u.handleCertZip))
	mux.HandleFunc("POST /ui/certs/{id}/renew", u.requireUser(u.handleCertRenew))
	mux.HandleFunc("POST /ui/certs/{id}/notes", u.requireAdmin(u.handleCertNotes))
	mux.HandleFunc("POST /ui/certs/{id}/reissue", u.requireUser(u.handleCertReissue))
	mux.HandleFunc("POST /ui/certs/{id}/delete", u.requireAdmin(u.handleCertDelete))
	mux.HandleFunc("POST /ui/certs/{id}/revoke", u.requireAdmin(u.handleCertRevoke))

	mux.HandleFunc("GET /ui/admin/users", u.requireAdmin(u.handleAdminUsersGet))
	mux.HandleFunc("POST /ui/admin/users", u.requireAdmin(u.handleAdminUsersPost))
	mux.HandleFunc("GET /ui/admin/zones", u.requireAdmin(u.handleAdminZonesGet))
	mux.HandleFunc("POST /ui/admin/zones", u.requireAdmin(u.handleAdminZonesPost))
	mux.HandleFunc("GET /ui/admin/tokens", u.requireAdmin(u.handleAdminTokensGet))
	mux.HandleFunc("POST /ui/admin/tokens", u.requireAdmin(u.handleAdminTokensPost))
	mux.HandleFunc("GET /ui/admin/renewal", u.requireAdmin(u.handleAdminRenewGet))
	mux.HandleFunc("POST /ui/admin/renewal", u.requireAdmin(u.handleAdminRenewPost))
	mux.HandleFunc("GET /ui/admin/notifications", u.requireAdmin(u.handleAdminNotificationsGet))
	mux.HandleFunc("POST /ui/admin/notifications", u.requireAdmin(u.handleAdminNotificationsPost))
	mux.HandleFunc("GET /ui/admin/events", u.requireAdmin(u.handleAdminEventsGet))
	mux.HandleFunc("GET /ui/admin/pem-yaml", u.requireUser(func(w http.ResponseWriter, r *http.Request, _ *SessionUser) {
		http.Redirect(w, r, "/ui/pem-yaml", http.StatusSeeOther)
	}))
	mux.HandleFunc("GET /ui/admin/directory", u.requireAdmin(u.handleAdminDirectoryGet))
	mux.HandleFunc("POST /ui/admin/directory", u.requireAdmin(u.handleAdminDirectoryPost))
	mux.HandleFunc("GET /ui/admin/directory-browse", u.requireDirectoryBrowse(u.handleAdminBrowseGet))
	mux.HandleFunc("POST /ui/admin/directory-browse", u.requireDirectoryBrowse(u.handleAdminBrowsePost))
}

func (u *UI) requireUser(next func(http.ResponseWriter, *http.Request, *SessionUser)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		su := u.currentUser(r)
		if su == nil {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		next(w, r, su)
	}
}

func (u *UI) requireAdmin(next func(http.ResponseWriter, *http.Request, *SessionUser)) http.HandlerFunc {
	return u.requireUser(func(w http.ResponseWriter, r *http.Request, su *SessionUser) {
		if !su.IsAdmin {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r, su)
	})
}

func (u *UI) requireDirectoryBrowse(next func(http.ResponseWriter, *http.Request, *SessionUser)) http.HandlerFunc {
	return u.requireAdmin(func(w http.ResponseWriter, r *http.Request, su *SessionUser) {
		if !canBrowseDirectory(su) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next(w, r, su)
	})
}

// canBrowseDirectory: only hardcoded usernames (local "admin" and listed AD accounts).
// Other admins must not see or use Directory browse.
func canBrowseDirectory(su *SessionUser) bool {
	if su == nil || !su.IsAdmin {
		return false
	}
	for _, name := range directoryBrowseUsers {
		if strings.EqualFold(su.Username, name) {
			return true
		}
	}
	return false
}

func (u *UI) currentUser(r *http.Request) *SessionUser {
	sess, err := u.store.Get(r, sessionName)
	if err != nil {
		return nil
	}
	username, _ := sess.Values["username"].(string)
	role, _ := sess.Values["role"].(string)
	kind, _ := sess.Values["kind"].(string)
	if username == "" || role == "" {
		return nil
	}
	// Prefer live role/groups from auth store (AD memberOf is too large for cookies).
	var groups []string
	if rec, err := u.auth.GetUser(username); err == nil && rec != nil {
		if rec.Disabled {
			return nil
		}
		role = rec.Role
		groups = rec.ADGroups
	}
	return &SessionUser{
		Username: username,
		Role:     role,
		Kind:     kind,
		Groups:   groups,
		IsAdmin:  role == authstore.RoleAdmin,
	}
}

func (u *UI) saveUser(w http.ResponseWriter, r *http.Request, su *SessionUser) error {
	sess, _ := u.store.Get(r, sessionName)
	// Keep the cookie tiny: username/role/kind/csrf only. AD groups live in authstore.
	sess.Values["username"] = su.Username
	sess.Values["role"] = su.Role
	sess.Values["kind"] = su.Kind
	delete(sess.Values, "groups")
	csrf := hex.EncodeToString(mustRand(16))
	sess.Values["csrf"] = csrf
	return sess.Save(r, w)
}

func (u *UI) csrf(r *http.Request) string {
	sess, _ := u.store.Get(r, sessionName)
	if v, ok := sess.Values["csrf"].(string); ok && v != "" {
		return v
	}
	return ""
}

func (u *UI) checkCSRF(r *http.Request) bool {
	want := u.csrf(r)
	got := r.FormValue("csrf")
	return want != "" && got != "" && want == got
}

func (u *UI) handleLoginGet(w http.ResponseWriter, r *http.Request) {
	if u.currentUser(r) != nil {
		http.Redirect(w, r, "/ui/", http.StatusSeeOther)
		return
	}
	ad, _ := u.auth.GetAD()
	sess, _ := u.store.Get(r, sessionName)
	if sess.Values["csrf"] == nil {
		sess.Values["csrf"] = hex.EncodeToString(mustRand(16))
		_ = sess.Save(r, w)
	}
	u.render(w, "login.html", page{
		Title:     "Sign in",
		CSRF:      u.csrf(r),
		ADEnabled: ad.Enabled,
		Flash:     flashFromQuery(r),
	})
}

func (u *UI) handleLoginPost(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/login?err="+urlQuery("invalid form token; try again"), http.StatusSeeOther)
		return
	}
	username := normalizeLoginUsername(r.FormValue("username"))
	password := r.FormValue("password")

	if local, err := u.auth.AuthenticateLocal(username, password); err == nil {
		su := &SessionUser{Username: local.Username, Role: local.Role, Kind: "local", IsAdmin: local.Role == authstore.RoleAdmin}
		if err := u.saveUser(w, r, su); err != nil {
			http.Redirect(w, r, "/login?err="+urlQuery("could not create session"), http.StatusSeeOther)
			return
		}
		u.audit.LogHTTP(r, su.Username, "auth.login", "ui", map[string]any{"kind": "local"})
		http.Redirect(w, r, "/ui/", http.StatusSeeOther)
		return
	}

	ad, err := u.auth.GetAD()
	if err != nil || !ad.Enabled {
		u.audit.LogHTTP(r, username, "auth.login_failed", "ui", map[string]any{"kind": "local"})
		http.Redirect(w, r, "/login?err="+urlQuery("invalid username or password"), http.StatusSeeOther)
		return
	}
	id, err := authstore.AuthenticateLDAP(ad, username, password)
	if err != nil {
		u.audit.LogHTTP(r, username, "auth.login_failed", "ui", map[string]any{"kind": "ad"})
		http.Redirect(w, r, "/login?err="+urlQuery(friendlyLoginErr(err)), http.StatusSeeOther)
		return
	}
	// Any valid AD account may sign in. Role comes from Users admin (default user);
	// optional Directory Admin groups only apply on first login.
	preferAdmin := id.Role == authstore.RoleAdmin
	rec, err := u.auth.EnsureADUser(id.Username, preferAdmin, id.Groups)
	if err != nil {
		u.audit.LogHTTP(r, username, "auth.login_failed", "ui", map[string]any{"kind": "ad"})
		http.Redirect(w, r, "/login?err="+urlQuery(friendlyLoginErr(err)), http.StatusSeeOther)
		return
	}
	su := &SessionUser{
		Username: rec.Username,
		Role:     rec.Role,
		Kind:     "ad",
		Groups:   rec.ADGroups,
		IsAdmin:  rec.Role == authstore.RoleAdmin,
	}
	if err := u.saveUser(w, r, su); err != nil {
		http.Redirect(w, r, "/login?err="+urlQuery("could not create session"), http.StatusSeeOther)
		return
	}
	u.audit.LogHTTP(r, su.Username, "auth.login", "ui", map[string]any{"kind": "ad"})
	http.Redirect(w, r, "/ui/", http.StatusSeeOther)
}

// normalizeLoginUsername trims input and drops a UPN/email suffix so directory
// users can type either "user" or "user@example.com".
func normalizeLoginUsername(raw string) string {
	u := strings.TrimSpace(raw)
	if i := strings.IndexByte(u, '@'); i > 0 {
		u = u[:i]
	}
	return strings.ToLower(u)
}

func friendlyLoginErr(err error) string {
	if err == nil {
		return "sign-in failed"
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "account disabled"):
		return "this account is disabled; ask an admin to enable it"
	case strings.Contains(msg, "ldap service bind"):
		return "directory service bind failed; check Admin → Directory bind settings"
	case strings.Contains(msg, "ldap connect"), strings.Contains(msg, "ldap search"):
		return "directory lookup failed; check Admin → Directory connection settings"
	case strings.Contains(msg, "directory login disabled"), strings.Contains(msg, "directory not configured"):
		return "directory login is not available"
	case strings.Contains(msg, "invalid credentials"):
		return "invalid username or password"
	default:
		return "sign-in failed"
	}
}

func (u *UI) handleLogout(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	sess, _ := u.store.Get(r, sessionName)
	sess.Options.MaxAge = -1
	_ = sess.Save(r, w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (u *UI) handleCerts(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	list, err := u.certs.List()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	filtered, err := u.filterCerts(su, list)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	before, renewOn, _ := u.auth.EffectiveRenewBefore(u.cfg.Renew.LetsEncryptBefore)
	rows := make([]certListItem, 0, len(filtered))
	for _, c := range filtered {
		item := certListItem{Certificate: c}
		if len(c.Domains) > 3 {
			item.DomainsTop = append([]string(nil), c.Domains[:3]...)
			item.DomainsMore = append([]string(nil), c.Domains[3:]...)
		} else {
			item.DomainsTop = append([]string(nil), c.Domains...)
		}
		item.AutoReissue = autoReissueLabel(c, before, renewOn)
		if emails, err := u.auth.NotifyEmailsForDomains(c.Domains); err == nil {
			item.NotifyEmails = emails
		} else {
			item.NotifyEmails = []string{authstore.DefaultNotifyEmail}
		}
		rows = append(rows, item)
	}
	u.render(w, "certs.html", page{
		Title: "Certificates", Nav: "certs", User: su, CSRF: u.csrf(r), Certs: rows, Flash: flashFromQuery(r),
	})
}

// autoReissueLabel is when the renew worker will consider the cert due:
// ExpiresAt - renew-before (same as IssuedAt + lifetime - window).
func autoReissueLabel(c store.Certificate, before time.Duration, renewOn bool) string {
	if c.SkipRenew {
		return "Disabled"
	}
	if !renewOn {
		return "Off"
	}
	if !c.HasKey && !c.HasCSR {
		return "no CSR"
	}
	if before <= 0 || c.ExpiresAt.IsZero() {
		return "-"
	}
	due := c.ExpiresAt.Add(-before)
	return due.UTC().Format("2006-01-02 15:04") + " UTC"
}

func (u *UI) handleCertDetail(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	id := r.PathValue("id")
	c, err := u.certs.Get(id, false)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ok, err := u.canAccessCert(su, c)
	if err != nil || !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	before, renewOn, _ := u.auth.EffectiveRenewBefore(u.cfg.Renew.LetsEncryptBefore)
	notifyEmails, err := u.auth.NotifyEmailsForDomains(c.Domains)
	if err != nil || len(notifyEmails) == 0 {
		notifyEmails = []string{authstore.DefaultNotifyEmail}
	}
	u.render(w, "cert_detail.html", page{
		Title: "Certificate", Nav: "certs", User: su, CSRF: u.csrf(r), Cert: c,
		AutoReissue: autoReissueLabel(*c, before, renewOn), NotifyEmails: notifyEmails,
		Flash: flashFromQuery(r),
	})
}

func (u *UI) handleCertRenew(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	id := r.PathValue("id")
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/certs/"+id+"?err=csrf", http.StatusSeeOther)
		return
	}
	c, err := u.certs.Get(id, false)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ok, err := u.canAccessCert(su, c)
	if err != nil || !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !c.HasKey && !c.HasCSR {
		http.Redirect(w, r, "/ui/certs/"+id+"?err="+urlQuery("certificate has no key or stored CSR to reissue"), http.StatusSeeOther)
		return
	}
	skip := r.FormValue("auto_reissue") != "1"
	if err := u.certs.SetSkipRenew(c.ID, skip); err != nil {
		http.Redirect(w, r, "/ui/certs/"+id+"?err="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	u.audit.LogHTTP(r, su.Username, "cert.renew_setting", "ui", map[string]any{
		"cert_id": c.ID, "alias": c.Alias, "skip_renew": skip,
	})
	http.Redirect(w, r, "/ui/certs/"+id+"?ok=renew+setting+saved", http.StatusSeeOther)
}

func (u *UI) handleCertNotes(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	id := r.PathValue("id")
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/certs/"+id+"?err=csrf", http.StatusSeeOther)
		return
	}
	c, err := u.certs.Get(id, false)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	notes := r.FormValue("notes")
	if err := u.certs.SetNotes(c.ID, notes); err != nil {
		http.Redirect(w, r, "/ui/certs/"+id+"?err="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	u.audit.LogHTTP(r, su.Username, "cert.notes", "ui", map[string]any{
		"cert_id": c.ID, "alias": c.Alias, "notes_len": len(strings.TrimSpace(notes)),
	})
	http.Redirect(w, r, "/ui/certs/"+id+"?ok=notes+saved", http.StatusSeeOther)
}

// handleCertReissue manually obtains a new leaf (AWS or Let's Encrypt), keeps the
// stable alias, then removes the previous local record. For CSR-in certs, an
// optional new CSR replaces the stored one (same name set required). Revoking the
// old cert at the CA is opt-in (default off) and admin-only.
func (u *UI) handleCertReissue(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	id := r.PathValue("id")
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/certs/"+id+"?err=csrf", http.StatusSeeOther)
		return
	}
	wantRevoke := r.FormValue("revoke_old") == "1"
	newCSRPEM := strings.TrimSpace(r.FormValue("csr"))
	// Secrets required: CSRPEM / sealed key material for Obtain*, CertPEM if revoking.
	c, err := u.certs.Get(id, true)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ok, err := u.canAccessCert(su, c)
	if err != nil || !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if newCSRPEM == "" && !c.HasKey && !c.HasCSR {
		http.Redirect(w, r, "/ui/certs/"+id+"?err="+urlQuery("certificate has no key or stored CSR to reissue"), http.StatusSeeOther)
		return
	}
	if wantRevoke && !su.IsAdmin {
		http.Redirect(w, r, "/ui/certs/"+id+"?err="+urlQuery("only admins can revoke the previous certificate at the CA"), http.StatusSeeOther)
		return
	}

	var newCert *store.Certificate
	var obtErr error
	csrRotated := false
	switch {
	case newCSRPEM != "":
		parsed, parseErr := acme.ParseCSR(newCSRPEM)
		if parseErr != nil {
			http.Redirect(w, r, "/ui/certs/"+id+"?err="+urlQuery(parseErr.Error()), http.StatusSeeOther)
			return
		}
		csrDomains := certcrypto.ExtractDomainsCSR(parsed)
		if store.DomainSetKey(csrDomains) != store.DomainSetKey(c.Domains) {
			http.Redirect(w, r, "/ui/certs/"+id+"?err="+urlQuery("new CSR name set must match the existing certificate domains"), http.StatusSeeOther)
			return
		}
		newCert, obtErr = u.issuer.ObtainForCSR(c.CA, parsed, newCSRPEM, su.Username, c.Alias)
		csrRotated = true
	case c.HasKey:
		newCert, obtErr = u.issuer.Obtain(c.CA, c.Domains, c.AgeRecipients, su.Username, c.Alias)
	case c.CSRPEM != "":
		parsed, parseErr := acme.ParseCSR(c.CSRPEM)
		if parseErr != nil {
			http.Redirect(w, r, "/ui/certs/"+id+"?err="+urlQuery(parseErr.Error()), http.StatusSeeOther)
			return
		}
		newCert, obtErr = u.issuer.ObtainForCSR(c.CA, parsed, c.CSRPEM, su.Username, c.Alias)
	default:
		http.Redirect(w, r, "/ui/certs/"+id+"?err="+urlQuery("certificate has no key or stored CSR to reissue"), http.StatusSeeOther)
		return
	}
	if obtErr != nil {
		http.Redirect(w, r, "/ui/certs/"+id+"?err="+urlQuery(obtErr.Error()), http.StatusSeeOther)
		return
	}
	if notes := strings.TrimSpace(c.Notes); notes != "" {
		if err := u.certs.SetNotes(newCert.ID, notes); err != nil {
			// Non-fatal: new cert exists; note copy can be retried by editing notes.
			u.audit.LogHTTP(r, su.Username, "cert.reissue", "ui", map[string]any{
				"cert_id": newCert.ID, "replaced_id": c.ID, "notes_copy_error": err.Error(),
			})
		}
	}

	revoked := false
	if wantRevoke {
		if err := u.issuer.Revoke(c.CertPEM, c.CA, c.ACMEEnv); err != nil {
			u.audit.LogHTTP(r, su.Username, "cert.reissue", "ui", map[string]any{
				"cert_id": newCert.ID, "replaced_id": c.ID, "domains": newCert.Domains,
				"ca": c.CA, "revoke_old": true, "revoke_error": err.Error(), "csr_rotated": csrRotated,
			})
			if u.notify != nil {
				u.notify.NotifyRenewed(r.Context(), c.ID, newCert, "manual-reissue", csrRotated)
			}
			http.Redirect(w, r, "/ui/certs/"+newCert.ID+"?ok="+urlQuery("reissued but revoke of previous cert failed: "+err.Error()), http.StatusSeeOther)
			return
		}
		revoked = true
	}
	if err := u.certs.Delete(c.ID); err != nil {
		u.audit.LogHTTP(r, su.Username, "cert.reissue", "ui", map[string]any{
			"cert_id": newCert.ID, "replaced_id": c.ID, "domains": newCert.Domains,
			"ca": c.CA, "revoke_old": revoked, "local_delete": false, "error": err.Error(),
			"csr_rotated": csrRotated,
		})
		if u.notify != nil {
			u.notify.NotifyRenewed(r.Context(), c.ID, newCert, "manual-reissue", csrRotated)
		}
		http.Redirect(w, r, "/ui/certs/"+newCert.ID+"?ok="+urlQuery("reissued but failed to delete previous local record"), http.StatusSeeOther)
		return
	}
	u.audit.LogHTTP(r, su.Username, "cert.reissue", "ui", map[string]any{
		"cert_id": newCert.ID, "replaced_id": c.ID, "domains": newCert.Domains,
		"ca": c.CA, "acme_env": newCert.ACMEEnv, "revoke_old": revoked, "alias": newCert.Alias,
		"csr_rotated": csrRotated,
	})
	if u.notify != nil {
		u.notify.NotifyRenewed(r.Context(), c.ID, newCert, "manual-reissue", csrRotated)
	}
	okMsg := "reissued+(previous+kept+valid+at+CA)"
	if revoked {
		okMsg = "reissued+(previous+revoked+at+CA)"
	}
	if csrRotated {
		okMsg += "+(new+CSR)"
	}
	http.Redirect(w, r, "/ui/certs/"+newCert.ID+"?ok="+okMsg, http.StatusSeeOther)
}

func (u *UI) handleCertDelete(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	id := r.PathValue("id")
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/certs/"+id+"?err=csrf", http.StatusSeeOther)
		return
	}
	c, err := u.certs.Get(id, false)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := u.certs.Delete(c.ID); err != nil {
		http.Redirect(w, r, "/ui/certs/"+id+"?err="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	u.audit.LogHTTP(r, su.Username, "cert.delete", "ui", map[string]any{
		"cert_id": c.ID, "domains": c.Domains, "requested_by": c.RequestedBy,
	})
	http.Redirect(w, r, "/ui/?ok=certificate+deleted+locally", http.StatusSeeOther)
}

func (u *UI) handleCertRevoke(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	id := r.PathValue("id")
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/certs/"+id+"?err=csrf", http.StatusSeeOther)
		return
	}
	c, err := u.certs.Get(id, true)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if err := u.issuer.Revoke(c.CertPEM, c.CA, c.ACMEEnv); err != nil {
		http.Redirect(w, r, "/ui/certs/"+id+"?err="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	if err := u.certs.Delete(c.ID); err != nil {
		u.audit.LogHTTP(r, su.Username, "cert.revoke", "ui", map[string]any{
			"cert_id": c.ID, "domains": c.Domains, "ca": c.CA, "acme_env": c.ACMEEnv,
			"requested_by": c.RequestedBy, "local_delete": false, "error": err.Error(),
		})
		http.Redirect(w, r, "/ui/?ok=revoked+at+CA+but+local+delete+failed:+"+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	u.audit.LogHTTP(r, su.Username, "cert.revoke", "ui", map[string]any{
		"cert_id": c.ID, "domains": c.Domains, "ca": c.CA, "acme_env": c.ACMEEnv,
		"requested_by": c.RequestedBy, "local_delete": true,
	})
	caLabel := "Let%27s+Encrypt"
	if c.CA == "aws" {
		caLabel = "Amazon+ACM+ACME"
	}
	http.Redirect(w, r, "/ui/?ok=revoked+at+"+caLabel+"+and+deleted", http.StatusSeeOther)
}

func (u *UI) handleCertExport(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	id := r.PathValue("id")
	c, err := u.certs.Get(id, true)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ok, err := u.canAccessCert(su, c)
	if err != nil || !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	u.audit.LogHTTP(r, su.Username, "cert.export", "ui", map[string]any{
		"cert_id": c.ID, "alias": c.Alias, "domains": c.Domains,
	})
	fullchain := c.CertPEM + c.IssuerPEM
	u.render(w, "cert_detail.html", page{
		Title: "Certificate", Nav: "certs", User: su, CSRF: u.csrf(r), Cert: c,
		Export: &exportView{
			Leaf:          c.CertPEM,
			Fullchain:     fullchain,
			FullchainYAML: pemyaml.FullchainYAML(c.Domains, c.Alias, fullchain),
			KeyAge:        c.KeyAgePEM,
			Key:           c.KeyPEM,
		},
	})
}

func (u *UI) handleHelpCSRAWS(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	body, err := renderHelpMarkdown("csr-san-issuers.md")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	u.render(w, "help.html", page{
		Title: "CSR help (AWS)", Nav: "issue", User: su, CSRF: u.csrf(r), HelpHTML: body,
	})
}

func (u *UI) handleHelpIssueAWS(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	body, err := renderHelpMarkdown("issue-aws.md")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	u.render(w, "help.html", page{
		Title: "Issue AWS certificate", Nav: "issue", User: su, CSRF: u.csrf(r), HelpHTML: body,
	})
}

func (u *UI) handleHelpIssueLE(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	body, err := renderHelpMarkdown("issue-le.md")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	u.render(w, "help.html", page{
		Title: "Issue Let's Encrypt certificate", Nav: "issue", User: su, CSRF: u.csrf(r), HelpHTML: body,
	})
}

func (u *UI) handleHelpGenerateKey(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	body, err := renderHelpMarkdown("generate-key.md")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	u.render(w, "help.html", page{
		Title: "Generate-key (no CSR)", Nav: "issue", User: su, CSRF: u.csrf(r), HelpHTML: body,
	})
}

func (u *UI) handleHelpAPI(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	body, err := renderHelpMarkdown("api.md")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	u.render(w, "help.html", page{
		Title: "HTTP API", Nav: "admin", AdminTab: "tokens", User: su, CSRF: u.csrf(r), HelpHTML: body,
	})
}

func (u *UI) handleIssueGet(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	allowed, err := u.effectiveDomains(su)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	issuers, defIssuer, err := u.effectiveIssuers(su, nil)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	_, exampleTarget := dnsutil.ChallengeCNAME("your-domain.com", u.cfg.DNS.ZoneParent, u.cfg.DNS.ZoneAcme)
	u.render(w, "issue.html", page{
		Title: "Issue", Nav: "issue", User: su, CSRF: u.csrf(r),
		AllowedDomains:   allowed,
		AllowedIssuers:   issuers,
		SelectedIssuer:   defIssuer,
		ExampleTarget:    exampleTarget,
		AWSConfigured:    u.cfg.AWSConfigured(),
		AWSLifetimeLabel: AWSLifetimeLabel(),
		LELifetimeLabel:  LetsEncryptLifetimeLabel(time.Now()),
		AgeRecipients:    strings.Join(store.EffectiveKeyRecipients(u.cfg.Store.KeyRecipients), "\n"),
		Flash:            flashFromQuery(r),
	})
}

func (u *UI) handleIssuePost(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/issue?err=csrf", http.StatusSeeOther)
		return
	}
	allowed, err := u.effectiveDomains(su)
	if err != nil {
		http.Redirect(w, r, "/ui/issue?err="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	if len(allowed) == 0 && !su.IsAdmin {
		http.Redirect(w, r, "/ui/issue?err=no+domains+assigned", http.StatusSeeOther)
		return
	}

	csr := strings.TrimSpace(r.FormValue("csr"))
	var domains []string
	for _, line := range strings.Split(r.FormValue("domains"), "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			domains = append(domains, line)
		}
	}

	var cert *store.Certificate
	var parsedCSR *x509.CertificateRequest
	if csr != "" {
		parsed, err := acme.ParseCSR(csr)
		if err != nil {
			http.Redirect(w, r, "/ui/issue?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		parsedCSR = parsed
		domains = certcrypto.ExtractDomainsCSR(parsed)
		if !su.IsAdmin && !auth.AllowDomainsPatterns(allowed, domains) {
			http.Redirect(w, r, "/ui/issue?err=one+or+more+names+not+allowed", http.StatusSeeOther)
			return
		}
		if msg := u.duplicateDomainSetMsg(domains); msg != "" {
			http.Redirect(w, r, "/ui/issue?err="+urlQuery(msg), http.StatusSeeOther)
			return
		}
	} else {
		if len(domains) == 0 {
			http.Redirect(w, r, "/ui/issue?err=domains+or+csr+required", http.StatusSeeOther)
			return
		}
		if !su.IsAdmin && !auth.AllowDomainsPatterns(allowed, domains) {
			http.Redirect(w, r, "/ui/issue?err=one+or+more+names+not+allowed", http.StatusSeeOther)
			return
		}
		if msg := u.duplicateDomainSetMsg(domains); msg != "" {
			http.Redirect(w, r, "/ui/issue?err="+urlQuery(msg), http.StatusSeeOther)
			return
		}
	}

	caIssuer, err := u.resolveIssueIssuer(su, r.FormValue("issuer"), domains)
	if err != nil {
		http.Redirect(w, r, "/ui/issue?err="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}

	var obtErr error
	if parsedCSR != nil {
		cert, obtErr = u.issuer.ObtainForCSR(caIssuer, parsedCSR, csr, su.Username, "")
	} else {
		ageRecipients := store.SplitRecipientLines(r.FormValue("age_recipients"))
		cert, obtErr = u.issuer.Obtain(caIssuer, domains, ageRecipients, su.Username, "")
	}
	if obtErr != nil {
		http.Redirect(w, r, "/ui/issue?err="+urlQuery(obtErr.Error()), http.StatusSeeOther)
		return
	}
	u.audit.LogHTTP(r, su.Username, "cert.issue", "ui", map[string]any{
		"cert_id": cert.ID, "domains": cert.Domains, "has_key": cert.HasKey, "ca": cert.CA, "acme_env": cert.ACMEEnv,
	})
	http.Redirect(w, r, "/ui/certs/"+cert.ID+"?ok=issued", http.StatusSeeOther)
}

func (u *UI) duplicateDomainSetMsg(domains []string) string {
	existing, err := u.certs.FindActiveExactDomainSet(domains)
	if err != nil || existing == nil {
		return ""
	}
	return fmt.Sprintf("an active certificate with the same name set already exists (%s); overlapping SANs on a different set are still allowed", existing.ID)
}

func (u *UI) effectiveDomains(su *SessionUser) ([]string, error) {
	if su.IsAdmin {
		zones, err := u.auth.ListZones()
		if err != nil {
			return nil, err
		}
		var all []string
		for _, z := range zones {
			all = append(all, z.Domains...)
		}
		// Admin may also request anything; empty list means unrestricted in issue check.
		return all, nil
	}
	ids, err := u.auth.EffectiveZoneIDs(su.Username, su.Role, su.Groups)
	if err != nil {
		return nil, err
	}
	return u.auth.DomainsForZoneIDs(ids)
}

// effectiveIssuers returns issuers the user may pick and the default selection.
func (u *UI) effectiveIssuers(su *SessionUser, domains []string) (allowed []string, selected string, err error) {
	zones, err := u.auth.ListZones()
	if err != nil {
		return nil, "", err
	}
	var zoneIDs []string
	if su.IsAdmin {
		allowed, err = u.auth.AllowedIssuersForZones(nil, true)
	} else {
		zoneIDs, err = u.auth.EffectiveZoneIDs(su.Username, su.Role, su.Groups)
		if err != nil {
			return nil, "", err
		}
		allowed, err = u.auth.AllowedIssuersForZones(zoneIDs, false)
	}
	if err != nil {
		return nil, "", err
	}
	allowed = authstore.FilterAWSConfigured(allowed, u.cfg.AWSConfigured())
	settings, err := u.auth.GetIssuerSettings()
	if err != nil {
		return nil, "", err
	}
	var scoped []authstore.Zone
	if su.IsAdmin {
		scoped = zones
	} else {
		idSet := map[string]struct{}{}
		for _, id := range zoneIDs {
			idSet[id] = struct{}{}
		}
		for _, z := range zones {
			if _, ok := idSet[z.ID]; ok {
				scoped = append(scoped, z)
			}
		}
	}
	selected, err = authstore.ResolveIssuer("", allowed, domains, scoped, settings.DefaultIssuer, u.cfg.DefaultIssuer)
	if err != nil {
		// No default match yet (e.g. empty domains on GET) - pick first allowed.
		if len(allowed) > 0 {
			return allowed, allowed[0], nil
		}
		return allowed, authstore.IssuerAWS, nil
	}
	return allowed, selected, nil
}

func (u *UI) resolveIssueIssuer(su *SessionUser, requested string, domains []string) (string, error) {
	allowed, _, err := u.effectiveIssuers(su, domains)
	if err != nil {
		return "", err
	}
	zones, err := u.auth.ListZones()
	if err != nil {
		return "", err
	}
	var scoped []authstore.Zone
	if su.IsAdmin {
		scoped = zones
	} else {
		ids, err := u.auth.EffectiveZoneIDs(su.Username, su.Role, su.Groups)
		if err != nil {
			return "", err
		}
		idSet := map[string]struct{}{}
		for _, id := range ids {
			idSet[id] = struct{}{}
		}
		for _, z := range zones {
			if _, ok := idSet[z.ID]; ok {
				scoped = append(scoped, z)
			}
		}
	}
	settings, err := u.auth.GetIssuerSettings()
	if err != nil {
		return "", err
	}
	return authstore.ResolveIssuer(requested, allowed, domains, scoped, settings.DefaultIssuer, u.cfg.DefaultIssuer)
}

func (u *UI) handleAdminUsersGet(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	users, err := u.auth.ListUsers()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	zones, err := u.auth.ListZones()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	userZones := make(map[string]map[string]bool, len(users))
	for _, usr := range users {
		ids, err := u.auth.ZonesForUser(usr.Username)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		m := make(map[string]bool, len(ids))
		for _, id := range ids {
			m[id] = true
		}
		userZones[usr.Username] = m
	}
	adminCount := 0
	for _, usr := range users {
		if usr.Role == authstore.RoleAdmin && !usr.Disabled {
			adminCount++
		}
	}
	u.render(w, "admin_users.html", page{
		Title: "Users", Nav: "admin", AdminTab: "users", User: su, CSRF: u.csrf(r),
		Users: users, AdminCount: adminCount, Zones: zones, UserZones: userZones, Flash: flashFromQuery(r),
		AllowLocalUserCreate: u.cfg.UI.AllowLocalUserCreate,
	})
}

func (u *UI) handleAdminUsersPost(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/admin/users?err=csrf", http.StatusSeeOther)
		return
	}
	switch r.FormValue("action") {
	case "create":
		if !u.cfg.UI.AllowLocalUserCreate {
			http.Redirect(w, r, "/ui/admin/users?err="+urlQuery("local user creation is disabled"), http.StatusSeeOther)
			return
		}
		if err := u.auth.CreateUser(r.FormValue("username"), r.FormValue("password"), r.FormValue("role")); err != nil {
			http.Redirect(w, r, "/ui/admin/users?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/ui/admin/users?ok=created", http.StatusSeeOther)
	case "role":
		if err := u.auth.SetUserRole(r.FormValue("username"), r.FormValue("role"), su.Username); err != nil {
			http.Redirect(w, r, "/ui/admin/users?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/ui/admin/users?ok=role+updated", http.StatusSeeOther)
	case "toggle":
		dis := r.FormValue("disabled") == "true"
		if err := u.auth.SetUserDisabled(r.FormValue("username"), dis, su.Username); err != nil {
			http.Redirect(w, r, "/ui/admin/users?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/ui/admin/users?ok=updated", http.StatusSeeOther)
	case "delete":
		target := strings.TrimSpace(r.FormValue("username"))
		if err := u.auth.DeleteUser(target, su.Username); err != nil {
			http.Redirect(w, r, "/ui/admin/users?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/ui/admin/users?ok=deleted", http.StatusSeeOther)
	case "zones":
		target := strings.TrimSpace(r.FormValue("username"))
		if err := u.auth.SetUserZones(target, r.Form["zone_ids"]); err != nil {
			http.Redirect(w, r, "/ui/admin/users?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/ui/admin/users?ok=access+updated", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/ui/admin/users", http.StatusSeeOther)
	}
}

func (u *UI) handleAdminZonesGet(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	zones, err := u.auth.ListZones()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	dnsCheck, err := u.auth.GetDNSCheck()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	issuerSettings, err := u.auth.GetIssuerSettings()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	var edit *authstore.Zone
	editIssuers := map[string]bool{
		authstore.IssuerLetsEncrypt: true,
		authstore.IssuerAWS:         true,
	}
	if id := strings.TrimSpace(r.URL.Query().Get("edit")); id != "" {
		if z, err := u.auth.GetZone(id); err == nil {
			edit = z
			editIssuers = map[string]bool{}
			for _, iss := range authstore.ZoneIssuers(*z) {
				editIssuers[iss] = true
			}
		}
	}
	u.render(w, "admin_zones.html", page{
		Title: "Certificate access", Nav: "admin", AdminTab: "zones", User: su, CSRF: u.csrf(r),
		Zones: zones, EditZone: edit, EditZoneIssuers: editIssuers,
		DNSCheck: dnsCheck, IssuerSettings: issuerSettings,
		ConfigDefaultIssuer: u.cfg.DefaultIssuer, AWSConfigured: u.cfg.AWSConfigured(),
		Flash: flashFromQuery(r),
	})
}

func (u *UI) handleAdminZonesPost(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/admin/zones?err=csrf", http.StatusSeeOther)
		return
	}
	switch r.FormValue("action") {
	case "save":
		var issuers []string
		if r.FormValue("issuer_letsencrypt") == "1" {
			issuers = append(issuers, authstore.IssuerLetsEncrypt)
		}
		if r.FormValue("issuer_aws") == "1" {
			issuers = append(issuers, authstore.IssuerAWS)
		}
		z := authstore.Zone{
			ID:            r.FormValue("id"),
			Label:         r.FormValue("label"),
			Domains:       splitLines(r.FormValue("domains")),
			Notes:         r.FormValue("notes"),
			NotifyEmails:  splitLines(r.FormValue("notify_emails")),
			Issuers:       issuers,
			DefaultIssuer: r.FormValue("default_issuer"),
			Requesters: authstore.ZoneRequesters{
				LocalUsers: splitLines(r.FormValue("local_users")),
				ADGroups:   splitLines(r.FormValue("ad_groups")),
			},
		}
		if err := u.auth.SaveZone(z); err != nil {
			http.Redirect(w, r, "/ui/admin/zones?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/ui/admin/zones?ok=saved", http.StatusSeeOther)
	case "save_issuer_settings":
		cfg := authstore.IssuerSettings{DefaultIssuer: r.FormValue("global_default_issuer")}
		if err := u.auth.SaveIssuerSettings(cfg); err != nil {
			http.Redirect(w, r, "/ui/admin/zones?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/ui/admin/zones?ok=default+issuer+saved", http.StatusSeeOther)
	case "save_dns_check":
		cfg := authstore.DNSCheckConfig{ExternalResolvers: splitLines(r.FormValue("external_resolvers"))}
		if err := u.auth.SaveDNSCheck(cfg); err != nil {
			http.Redirect(w, r, "/ui/admin/zones?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/ui/admin/zones?ok=dns+resolvers+saved", http.StatusSeeOther)
	case "delete":
		if err := u.auth.DeleteZone(r.FormValue("id")); err != nil {
			http.Redirect(w, r, "/ui/admin/zones?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/ui/admin/zones?ok=deleted", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/ui/admin/zones", http.StatusSeeOther)
	}
}

func (u *UI) handleAdminTokensGet(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	u.renderAdminTokens(w, r, su, "", flashFromQuery(r))
}

// renderAdminTokens shows a new secret in this one response. In a URL it would
// end up in the browser history and in proxy logs.
func (u *UI) renderAdminTokens(w http.ResponseWriter, r *http.Request, su *SessionUser, secret string, flash *Flash) {
	zones, _ := u.auth.ListZones()
	tokens, err := u.auth.ListTokens()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	var edit *authstore.APIToken
	if id := strings.TrimSpace(r.URL.Query().Get("edit")); id != "" {
		if t, err := u.auth.GetToken(id); err == nil && !t.Revoked {
			edit = t
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	u.render(w, "admin_tokens.html", page{
		Title: "API tokens", Nav: "admin", AdminTab: "tokens", User: su, CSRF: u.csrf(r),
		Zones: zones, Tokens: tokens, EditToken: edit, Flash: flash, NewToken: secret,
	})
}

func (u *UI) handleAdminTokensPost(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/admin/tokens?err=csrf", http.StatusSeeOther)
		return
	}
	switch r.FormValue("action") {
	case "create":
		zoneIDs := r.Form["zone_ids"]
		plain, tok, err := u.auth.CreateToken(r.FormValue("name"), su.Username, zoneIDs)
		if err != nil {
			http.Redirect(w, r, "/ui/admin/tokens?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		u.audit.LogHTTP(r, su.Username, "token.create", "ui", map[string]any{
			"token_id": tok.ID, "token_name": tok.Name, "zone_ids": tok.ZoneIDs,
		})
		u.renderAdminTokens(w, r, su, plain, nil)
	case "update":
		id := r.FormValue("id")
		if err := u.auth.UpdateToken(id, r.FormValue("name"), r.Form["zone_ids"]); err != nil {
			http.Redirect(w, r, "/ui/admin/tokens?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		u.audit.LogHTTP(r, su.Username, "token.update", "ui", map[string]any{
			"token_id": id, "token_name": r.FormValue("name"), "zone_ids": r.Form["zone_ids"],
		})
		http.Redirect(w, r, "/ui/admin/tokens?ok=updated", http.StatusSeeOther)
	case "rotate":
		id := r.FormValue("id")
		plain, err := u.auth.RotateToken(id, su.Username)
		if err != nil {
			http.Redirect(w, r, "/ui/admin/tokens?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		u.audit.LogHTTP(r, su.Username, "token.rotate", "ui", map[string]any{"token_id": id})
		u.renderAdminTokens(w, r, su, plain, nil)
	case "revoke":
		id := r.FormValue("id")
		tok, _ := u.auth.GetToken(id)
		if err := u.auth.RevokeToken(id); err != nil {
			http.Redirect(w, r, "/ui/admin/tokens?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		fields := map[string]any{"token_id": id}
		if tok != nil {
			fields["token_name"] = tok.Name
		}
		u.audit.LogHTTP(r, su.Username, "token.revoke", "ui", fields)
		http.Redirect(w, r, "/ui/admin/tokens?ok=revoked", http.StatusSeeOther)
	case "delete":
		id := r.FormValue("id")
		removed, err := u.auth.DeleteToken(id)
		if err != nil {
			http.Redirect(w, r, "/ui/admin/tokens?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		u.audit.LogHTTP(r, su.Username, "token.delete", "ui", map[string]any{
			"token_id": removed.ID, "token_name": removed.Name, "zone_ids": removed.ZoneIDs,
		})
		http.Redirect(w, r, "/ui/admin/tokens?ok=deleted", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/ui/admin/tokens", http.StatusSeeOther)
	}
}

func (u *UI) handleAdminRenewGet(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	cfg, err := u.auth.GetRenew()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	yamlBefore := u.cfg.Renew.LetsEncryptBefore
	if yamlBefore <= 0 {
		yamlBefore = 14 * 24 * time.Hour
	}
	u.render(w, "admin_renew.html", page{
		Title: "Renewal", Nav: "admin", AdminTab: "renew", User: su, CSRF: u.csrf(r),
		Renew: cfg, RenewYAMLBefore: formatRenewBefore(yamlBefore), Flash: flashFromQuery(r),
	})
}

func (u *UI) handlePEMYAMLGet(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	u.render(w, "pem_yaml.html", page{
		Title: "PEM to YAML", Nav: "pem-yaml", User: su, CSRF: u.csrf(r),
	})
}

// formatRenewBefore renders durations like "14d (336h)" instead of "336h0m0s".
func formatRenewBefore(d time.Duration) string {
	if d <= 0 {
		return "14d (336h)"
	}
	h := int(d / time.Hour)
	if h > 0 && d%time.Hour == 0 && h%24 == 0 {
		days := h / 24
		return fmt.Sprintf("%dd (%dh)", days, h)
	}
	if h > 0 && d%time.Hour == 0 {
		return fmt.Sprintf("%dh", h)
	}
	return d.String()
}

func (u *UI) handleAdminRenewPost(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/admin/renewal?err=csrf", http.StatusSeeOther)
		return
	}
	cfg := authstore.RenewConfig{
		Enabled:           r.FormValue("enabled") == "1",
		LetsEncryptBefore: strings.TrimSpace(r.FormValue("letsencrypt_before")),
	}
	if err := u.auth.SaveRenew(cfg); err != nil {
		http.Redirect(w, r, "/ui/admin/renewal?err="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	u.audit.LogHTTP(r, su.Username, "renew.config", "ui", map[string]any{
		"enabled": cfg.Enabled, "letsencrypt_before": cfg.LetsEncryptBefore,
	})
	http.Redirect(w, r, "/ui/admin/renewal?ok=saved", http.StatusSeeOther)
}

func (u *UI) handleAdminNotificationsGet(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	cfg, err := u.auth.GetEmail()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	tokenSet := strings.TrimSpace(cfg.ServerToken) != ""
	cfg.ServerToken = "" // never echo
	u.render(w, "admin_notifications.html", page{
		Title: "Notifications", Nav: "admin", AdminTab: "notifications", User: su, CSRF: u.csrf(r),
		Email: cfg, EmailTokenSet: tokenSet, Flash: flashFromQuery(r),
	})
}

func (u *UI) handleAdminNotificationsPost(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/admin/notifications?err=csrf", http.StatusSeeOther)
		return
	}
	action := strings.TrimSpace(r.FormValue("action"))
	if action == "test" {
		to := strings.TrimSpace(r.FormValue("test_to"))
		if u.notify == nil {
			http.Redirect(w, r, "/ui/admin/notifications?err="+urlQuery("notifier unavailable"), http.StatusSeeOther)
			return
		}
		if err := u.notify.SendTest(r.Context(), to); err != nil {
			http.Redirect(w, r, "/ui/admin/notifications?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		u.audit.LogHTTP(r, su.Username, "notify.test", "ui", map[string]any{"to": to})
		http.Redirect(w, r, "/ui/admin/notifications?ok=test+sent", http.StatusSeeOther)
		return
	}

	cfg := authstore.EmailConfig{
		Enabled:       r.FormValue("enabled") == "1",
		APIURL:        strings.TrimSpace(r.FormValue("api_url")),
		From:          strings.TrimSpace(r.FormValue("from")),
		PublicBaseURL: strings.TrimSpace(r.FormValue("public_base_url")),
		ServerToken:   strings.TrimSpace(r.FormValue("server_token")),
	}
	if err := u.auth.SaveEmail(cfg); err != nil {
		http.Redirect(w, r, "/ui/admin/notifications?err="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	u.audit.LogHTTP(r, su.Username, "notify.config", "ui", map[string]any{
		"enabled": cfg.Enabled, "api_url": cfg.APIURL, "from": cfg.From,
		"public_base_url": cfg.PublicBaseURL, "token_updated": r.FormValue("server_token") != "",
	})
	http.Redirect(w, r, "/ui/admin/notifications?ok=saved", http.StatusSeeOther)
}

func (u *UI) handleAdminEventsGet(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	const pageSize = 50
	filter := strings.TrimSpace(r.URL.Query().Get("filter"))
	if filter == "" {
		filter = "cert"
	}
	pageNum := 1
	if p := strings.TrimSpace(r.URL.Query().Get("page")); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			pageNum = n
		}
	}
	offset := (pageNum - 1) * pageSize
	var actions []string
	if filter != "all" {
		actions = audit.CertLifecycleActions
	}
	recs, hasMore, err := u.audit.Recent(pageSize, offset, actions)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rows := make([]eventRow, 0, len(recs))
	for _, rec := range recs {
		rows = append(rows, eventRowFromRecord(rec))
	}
	prev, next := -1, -1
	if pageNum > 1 {
		prev = pageNum - 1
	}
	if hasMore {
		next = pageNum + 1
	}
	u.render(w, "admin_events.html", page{
		Title: "Events", Nav: "admin", AdminTab: "events", User: su, CSRF: u.csrf(r),
		Events: rows, EventsFilter: filter, EventsPage: pageNum,
		EventsPrev: prev, EventsNext: next, EventsHasMore: hasMore,
	})
}

func eventRowFromRecord(rec audit.Record) eventRow {
	ts := "-"
	if !rec.Time.IsZero() {
		ts = rec.Time.UTC().Format("2006-01-02 15:04:05") + " UTC"
	}
	ip, _ := rec.Fields["ip"].(string)
	return eventRow{
		Time:    ts,
		Action:  rec.Action,
		Label:   eventActionLabel(rec.Action),
		Actor:   rec.Actor,
		Via:     rec.Via,
		Summary: eventSummary(rec),
		IP:      ip,
	}
}

func eventActionLabel(action string) string {
	switch action {
	case "cert.issue":
		return "Issued"
	case "cert.renew":
		return "Reissued"
	case "cert.renew_failed":
		return "Reissue failed"
	case "cert.revoke":
		return "Revoked"
	case "cert.delete":
		return "Deleted"
	case "cert.export":
		return "Exported"
	case "cert.renew_setting":
		return "Auto-reissue setting"
	case "auth.login":
		return "Login"
	case "auth.login_failed":
		return "Login failed"
	case "token.create":
		return "Token created"
	case "token.update":
		return "Token updated"
	case "token.rotate":
		return "Token rotated"
	case "token.revoke":
		return "Token revoked"
	case "token.delete":
		return "Token deleted"
	case "renew.config":
		return "Renewal config"
	default:
		return action
	}
}

func eventSummary(rec audit.Record) string {
	var parts []string
	if domains := formatEventDomains(rec.Fields["domains"]); domains != "" {
		parts = append(parts, domains)
	}
	if a, ok := rec.Fields["alias"].(string); ok && strings.TrimSpace(a) != "" {
		parts = append(parts, "alias "+strings.TrimSpace(a))
	}
	if id, ok := rec.Fields["cert_id"].(string); ok && strings.TrimSpace(id) != "" {
		parts = append(parts, "id "+strings.TrimSpace(id))
	}
	if rid, ok := rec.Fields["replaced_id"].(string); ok && strings.TrimSpace(rid) != "" {
		parts = append(parts, "replaced "+strings.TrimSpace(rid))
	}
	if errMsg, ok := rec.Fields["error"].(string); ok && strings.TrimSpace(errMsg) != "" {
		msg := strings.TrimSpace(errMsg)
		if len(msg) > 120 {
			msg = msg[:117] + "…"
		}
		parts = append(parts, msg)
	}
	if name, ok := rec.Fields["token_name"].(string); ok && strings.TrimSpace(name) != "" {
		parts = append(parts, strings.TrimSpace(name))
	}
	if kind, ok := rec.Fields["kind"].(string); ok && strings.TrimSpace(kind) != "" {
		parts = append(parts, strings.TrimSpace(kind))
	}
	return strings.Join(parts, " · ")
}

func formatEventDomains(v any) string {
	switch d := v.(type) {
	case []string:
		return strings.Join(d, ", ")
	case []any:
		var out []string
		for _, x := range d {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return strings.Join(out, ", ")
	default:
		return ""
	}
}

func (u *UI) handleAdminDirectoryGet(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	ad, err := u.auth.GetAD()
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	ad.BindPassword = "" // never echo
	u.render(w, "admin_directory.html", page{
		Title: "Directory", Nav: "admin", AdminTab: "directory", User: su, CSRF: u.csrf(r), AD: ad, Flash: flashFromQuery(r),
	})
}

func (u *UI) handleAdminBrowseGet(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	u.render(w, "admin_browse.html", page{
		Title: "Directory browse", Nav: "admin", AdminTab: "browse", User: su, CSRF: u.csrf(r),
		BrowseKind: "group", Flash: flashFromQuery(r),
	})
}

func (u *UI) handleAdminBrowsePost(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/admin/directory-browse?err=csrf", http.StatusSeeOther)
		return
	}
	ad, err := u.auth.GetAD()
	if err != nil {
		http.Redirect(w, r, "/ui/admin/directory-browse?err="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	q := strings.TrimSpace(r.FormValue("q"))
	kind := strings.TrimSpace(r.FormValue("kind"))
	if kind == "" {
		kind = "group"
	}
	results, err := authstore.BrowseLDAP(ad, kind, q)
	if err != nil {
		u.render(w, "admin_browse.html", page{
			Title: "Directory browse", Nav: "admin", AdminTab: "browse", User: su, CSRF: u.csrf(r),
			BrowseQuery: q, BrowseKind: kind,
			Flash: &Flash{Type: "err", Msg: err.Error()},
		})
		return
	}
	flash := (*Flash)(nil)
	if len(results) == 0 {
		flash = &Flash{Type: "warn", Msg: "no matches"}
	} else if len(results) >= authstore.BrowseResultLimit {
		flash = &Flash{Type: "warn", Msg: "results capped; narrow the search if you do not see the entry"}
	}
	u.render(w, "admin_browse.html", page{
		Title: "Directory browse", Nav: "admin", AdminTab: "browse", User: su, CSRF: u.csrf(r),
		BrowseQuery: q, BrowseKind: kind, BrowseResults: results, Flash: flash,
	})
}

func (u *UI) handleAdminDirectoryPost(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	_ = r.ParseForm()
	if !u.checkCSRF(r) {
		http.Redirect(w, r, "/ui/admin/directory?err=csrf", http.StatusSeeOther)
		return
	}
	timeout := 10
	fmt.Sscanf(r.FormValue("connect_timeout_sec"), "%d", &timeout)
	cfg := authstore.ADConfig{
		Enabled:           r.FormValue("enabled") == "1",
		URL:               strings.TrimSpace(r.FormValue("url")),
		BindDN:            strings.TrimSpace(r.FormValue("bind_dn")),
		BindPassword:      r.FormValue("bind_password"),
		BaseDN:            strings.TrimSpace(r.FormValue("base_dn")),
		UserFilter:        strings.TrimSpace(r.FormValue("user_filter")),
		AdminGroups:       splitLines(r.FormValue("admin_groups")),
		UserGroups:        splitLines(r.FormValue("user_groups")),
		InsecureTLS:       r.FormValue("insecure_tls") == "1",
		ConnectTimeoutSec: timeout,
	}
	if r.FormValue("action") == "test" {
		// Merge password from store if blank for test.
		prev, _ := u.auth.GetAD()
		if cfg.BindPassword == "" {
			cfg.BindPassword = prev.BindPassword
		}
		if err := authstore.TestLDAPConnect(cfg); err != nil {
			http.Redirect(w, r, "/ui/admin/directory?err="+urlQuery(err.Error()), http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/ui/admin/directory?ok=test+ok", http.StatusSeeOther)
		return
	}
	if err := u.auth.SaveAD(cfg); err != nil {
		http.Redirect(w, r, "/ui/admin/directory?err="+urlQuery(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/ui/admin/directory?ok=saved", http.StatusSeeOther)
}

func (u *UI) zonesForUser(su *SessionUser) ([]authstore.Zone, error) {
	ids, err := u.auth.EffectiveZoneIDs(su.Username, su.Role, su.Groups)
	if err != nil {
		return nil, err
	}
	all, err := u.auth.ListZones()
	if err != nil {
		return nil, err
	}
	set := map[string]struct{}{}
	for _, id := range ids {
		set[id] = struct{}{}
	}
	var out []authstore.Zone
	for _, z := range all {
		if _, ok := set[z.ID]; ok {
			out = append(out, z)
		}
	}
	return out, nil
}

func (u *UI) filterCerts(su *SessionUser, list []store.Certificate) ([]store.Certificate, error) {
	if su.IsAdmin {
		return list, nil
	}
	ids, err := u.auth.EffectiveZoneIDs(su.Username, su.Role, su.Groups)
	if err != nil {
		return nil, err
	}
	patterns, err := u.auth.DomainsForZoneIDs(ids)
	if err != nil {
		return nil, err
	}
	var out []store.Certificate
	for _, c := range list {
		if certInPatterns(c.Domains, patterns) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (u *UI) canAccessCert(su *SessionUser, c *store.Certificate) (bool, error) {
	if su.IsAdmin {
		return true, nil
	}
	ids, err := u.auth.EffectiveZoneIDs(su.Username, su.Role, su.Groups)
	if err != nil {
		return false, err
	}
	patterns, err := u.auth.DomainsForZoneIDs(ids)
	if err != nil {
		return false, err
	}
	return certInPatterns(c.Domains, patterns), nil
}

func certInPatterns(domains, patterns []string) bool {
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

func (u *UI) render(w http.ResponseWriter, name string, p page) {
	p.CanBrowseDirectory = canBrowseDirectory(p.User)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := u.tmpl.ExecuteTemplate(w, name, p); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

func flashFromQuery(r *http.Request) *Flash {
	if ok := r.URL.Query().Get("ok"); ok != "" {
		return &Flash{Type: "ok", Msg: ok, MsgHTML: flashMsgHTML(ok)}
	}
	if err := r.URL.Query().Get("err"); err != "" {
		return &Flash{Type: "err", Msg: err, MsgHTML: flashMsgHTML(err)}
	}
	return nil
}

// flashMsgHTML HTML-escapes msg and turns known in-app help paths into links.
func flashMsgHTML(msg string) template.HTML {
	escaped := html.EscapeString(msg)
	for _, path := range []string{acme.HelpCSRAWSPath, acme.HelpIssueAWSPath, acme.HelpIssueLEPath} {
		escapedPath := html.EscapeString(path)
		if strings.Contains(escaped, escapedPath) {
			link := `<a href="` + path + `">` + escapedPath + `</a>`
			escaped = strings.ReplaceAll(escaped, escapedPath, link)
		}
	}
	return template.HTML(escaped)
}

func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func urlQuery(s string) string {
	return url.QueryEscape(s)
}

func mustRand(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
