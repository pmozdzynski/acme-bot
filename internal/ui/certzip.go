package ui

import (
	"archive/zip"
	"bytes"
	"io/fs"
	"mime"
	"net/http"
	"strings"

	"example.com/acme-bot/internal/store"
)

type zipFile struct {
	name, body string
	mode       fs.FileMode
}

// certZipFiles lists the files of the ZIP download. Empty ones are left out.
func certZipFiles(c *store.Certificate) []zipFile {
	return []zipFile{
		{"cert.pem", c.CertPEM, 0o644},
		{"chain.pem", c.IssuerPEM, 0o644},
		{"fullchain.pem", c.CertPEM + c.IssuerPEM, 0o644},
		{"request.csr", c.CSRPEM, 0o644},
		{"key.pem.age", c.KeyAgePEM, 0o600}, // decrypt with the age identity
		{"key.pem", c.KeyPEM, 0o600},        // legacy certificates from before age sealing
	}
}

// certZipName is the folder and file name: first domain plus issue date.
func certZipName(c *store.Certificate) string {
	name := c.Alias
	if len(c.Domains) > 0 {
		name = strings.Replace(strings.ToLower(c.Domains[0]), "*.", "wildcard.", 1)
	}
	name = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-':
			return r
		}
		return '_'
	}, name)
	return strings.TrimLeft(name, ".") + "-" + c.IssuedAt.UTC().Format("2006-01-02")
}

func certZip(c *store.Certificate) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	dir := certZipName(c)
	for _, f := range certZipFiles(c) {
		if f.body == "" {
			continue
		}
		h := &zip.FileHeader{Name: dir + "/" + f.name, Method: zip.Deflate, Modified: c.IssuedAt.UTC()}
		h.SetMode(f.mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(f.body)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// handleCertZip sends the same material as the export page as one ZIP file.
func (u *UI) handleCertZip(w http.ResponseWriter, r *http.Request, su *SessionUser) {
	c, err := u.certs.Get(r.PathValue("id"), true)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	ok, err := u.canAccessCert(su, c)
	if err != nil || !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	b, err := certZip(c)
	if err != nil {
		http.Error(w, "could not create the ZIP file", http.StatusInternalServerError)
		return
	}
	u.audit.LogHTTP(r, su.Username, "cert.export", "ui", map[string]any{
		"cert_id": c.ID, "alias": c.Alias, "domains": c.Domains, "format": "zip",
	})
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": certZipName(c) + ".zip"}))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(b)
}
