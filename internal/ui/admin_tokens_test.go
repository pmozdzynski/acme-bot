package ui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"example.com/acme-bot/internal/audit"
	"example.com/acme-bot/internal/authstore"
	"example.com/acme-bot/internal/config"
	"example.com/acme-bot/internal/store"
)

// A new secret must be in the page itself. A redirect would put it in the
// browser history and in proxy logs.
func TestAdminTokenSecretIsNotInAURL(t *testing.T) {
	dir := t.TempDir()
	certs, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	as, err := authstore.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := as.BootstrapAdmin("admin", "secret-admin-pass"); err != nil {
		t.Fatal(err)
	}
	al, err := audit.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	u, err := New(&config.Config{}, certs, nil, as, al, nil)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	u.Mount(mux)
	cookies := map[string]*http.Cookie{}
	do := func(method, path string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		if form != nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		for _, c := range w.Result().Cookies() {
			cookies[c.Name] = c
		}
		return w
	}
	csrfField := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	post := func(page, path string, form url.Values) *httptest.ResponseRecorder {
		m := csrfField.FindStringSubmatch(do(http.MethodGet, page, nil).Body.String())
		if m == nil {
			t.Fatalf("%s: no csrf field", page)
		}
		form.Set("csrf", m[1])
		return do(http.MethodPost, path, form)
	}
	secret := regexp.MustCompile(`data-copy="([0-9a-f]{64})"`)

	post("/login", "/login", url.Values{"username": {"admin"}, "password": {"secret-admin-pass"}})
	const page = "/ui/admin/tokens"
	created := post(page, page, url.Values{"action": {"create"}, "name": {"ci"}, "zone_ids": {"z"}})
	tokens, err := as.ListTokens()
	if err != nil || len(tokens) != 1 {
		t.Fatalf("%v %v", tokens, err)
	}
	rotated := post(page, page, url.Values{"action": {"rotate"}, "id": {tokens[0].ID}})
	for name, w := range map[string]*httptest.ResponseRecorder{"create": created, "rotate": rotated} {
		if w.Code != http.StatusOK || w.Header().Get("Location") != "" || !secret.MatchString(w.Body.String()) {
			t.Errorf("%s: %d, Location %q", name, w.Code, w.Header().Get("Location"))
		}
	}
	if m := secret.FindStringSubmatch(rotated.Body.String()); m != nil {
		if _, err := as.LookupToken(m[1]); err != nil {
			t.Error("the shown secret does not work")
		}
	}
	if secret.MatchString(do(http.MethodGet, page+"?token="+strings.Repeat("a", 64), nil).Body.String()) {
		t.Error("the page still shows a secret from the URL")
	}
}
