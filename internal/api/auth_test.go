package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"example.com/acme-bot/internal/authstore"
	"example.com/acme-bot/internal/config"
)

func TestAPIAuth(t *testing.T) {
	as, err := authstore.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	scoped, _, err := as.CreateToken("ci", "admin", []string{"zone-1"})
	if err != nil {
		t.Fatal(err)
	}
	revoked, tok, err := as.CreateToken("old", "admin", []string{"zone-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := as.RevokeToken(tok.ID); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name      string
		apiToken  string
		header    string
		wantCode  int
		wantAdmin bool
	}{
		{"no api_token, made-up token", "", "Bearer nonsense", http.StatusUnauthorized, false},
		{"no api_token, no header", "", "", http.StatusUnauthorized, false},
		{"no api_token, empty bearer", "", "Bearer ", http.StatusUnauthorized, false},
		{"no api_token, revoked token", "", "Bearer " + revoked, http.StatusUnauthorized, false},
		{"no api_token, scoped token", "", "Bearer " + scoped, http.StatusOK, false},
		{"api_token, made-up token", "secret", "Bearer nonsense", http.StatusUnauthorized, false},
		{"api_token, prefix of token", "secret", "Bearer secre", http.StatusUnauthorized, false},
		{"api_token, right token", "secret", "Bearer secret", http.StatusOK, true},
		{"api_token, scoped token", "secret", "Bearer " + scoped, http.StatusOK, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Server{cfg: &config.Config{APIToken: tt.apiToken}, auth: as}
			var got *APIPrincipal
			h := s.apiAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got = principal(r)
			}))
			r := httptest.NewRequest(http.MethodGet, "/v1/certs", nil)
			if tt.header != "" {
				r.Header.Set("Authorization", tt.header)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)

			if w.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d", w.Code, tt.wantCode)
			}
			if tt.wantCode != http.StatusOK {
				if got != nil {
					t.Fatal("handler ran for a rejected request")
				}
				return
			}
			if got == nil || got.Admin != tt.wantAdmin {
				t.Fatalf("principal = %+v, want admin=%v", got, tt.wantAdmin)
			}
		})
	}
}
