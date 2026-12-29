package ui

import (
	"archive/zip"
	"bytes"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"example.com/acme-bot/internal/audit"
	"example.com/acme-bot/internal/authstore"
	"example.com/acme-bot/internal/config"
	"example.com/acme-bot/internal/store"
)

func unzip(t *testing.T, b []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(rc)
		if err != nil {
			t.Fatal(err)
		}
		_ = rc.Close()
		out[f.Name] = string(body)
	}
	return out
}

func TestCertZipDownload(t *testing.T) {
	dir := t.TempDir()
	certs, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	as, err := authstore.New(dir)
	if err != nil {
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
	c, err := certs.Save(store.SaveRequest{
		Domains: []string{"*.app.example.com", "app.example.com"}, CertPEM: "leaf\n", IssuerPEM: "issuer\n", CSRPEM: "csr\n",
		CA: "letsencrypt", NotAfter: time.Now().Add(48 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func(id string, su *SessionUser) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/ui/certs/"+id+"/zip", nil)
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		u.handleCertZip(w, r, su)
		return w
	}

	w := get(c.ID, &SessionUser{Username: "admin", IsAdmin: true})
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("got %d %q", w.Code, w.Header().Get("Content-Type"))
	}
	name := "wildcard.app.example.com-" + c.IssuedAt.UTC().Format("2006-01-02")
	if cd := w.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") || !strings.Contains(cd, name+".zip") {
		t.Errorf("Content-Disposition: %q", cd)
	}
	want := map[string]string{
		name + "/cert.pem": "leaf\n", name + "/chain.pem": "issuer\n",
		name + "/fullchain.pem": "leaf\nissuer\n", name + "/request.csr": "csr\n",
	}
	if got := unzip(t, w.Body.Bytes()); !maps.Equal(got, want) {
		t.Errorf("zip content: %v", got)
	}

	if w := get(c.ID, &SessionUser{Username: "someone"}); w.Code != http.StatusForbidden || w.Body.Len() > 50 {
		t.Errorf("a user without access must get 403, got %d", w.Code)
	}
	if w := get("missing", &SessionUser{Username: "admin", IsAdmin: true}); w.Code != http.StatusNotFound {
		t.Errorf("unknown id: got %d", w.Code)
	}
}

func TestCertZipNameIsSafe(t *testing.T) {
	c := &store.Certificate{Domains: []string{"../../etc/x\"y"}, IssuedAt: time.Unix(0, 0)}
	if got := certZipName(c); strings.ContainsAny(got, "/\\\"") || strings.HasPrefix(got, ".") {
		t.Errorf("unsafe name %q", got)
	}
}

// Generate-key certificates carry the sealed key, never a plaintext one.
func TestCertZipIncludesSealedKey(t *testing.T) {
	c := &store.Certificate{Domains: []string{"app.example.com"}, CertPEM: "leaf\n", IssuerPEM: "issuer\n", KeyAgePEM: "sealed\n"}
	b, err := certZip(c)
	if err != nil {
		t.Fatal(err)
	}
	got, dir := unzip(t, b), certZipName(c)
	if got[dir+"/key.pem.age"] != "sealed\n" {
		t.Errorf("sealed key missing: %v", got)
	}
	for _, absent := range []string{"/key.pem", "/request.csr"} {
		if _, ok := got[dir+absent]; ok {
			t.Errorf("unexpected %s", absent)
		}
	}
}
