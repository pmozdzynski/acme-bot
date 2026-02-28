package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRelayClientSend(t *testing.T) {
	var gotToken, gotCT string
	var gotBody emailRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-Server-Token")
		gotCT = r.Header.Get("Content-Type")
		b, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(b, &gotBody); err != nil {
			t.Errorf("json: %v", err)
		}
		_ = json.NewEncoder(w).Encode(emailResponse{ErrorCode: 0, Message: "OK", MessageID: "m1"})
	}))
	defer srv.Close()

	c := &RelayClient{HTTP: srv.Client()}
	err := c.Send(context.Background(), srv.URL, "tok-123", "acme-bot <noreply@example.com>",
		[]string{"ops@example.com", " ops@example.com ", "team@example.com"},
		"hello", "body text")
	if err != nil {
		t.Fatal(err)
	}
	if gotToken != "tok-123" {
		t.Fatalf("token=%q", gotToken)
	}
	if !strings.HasPrefix(gotCT, "application/json") {
		t.Fatalf("content-type=%q", gotCT)
	}
	if gotBody.From != "acme-bot <noreply@example.com>" || gotBody.Subject != "hello" || gotBody.TextBody != "body text" {
		t.Fatalf("%+v", gotBody)
	}
	if gotBody.To != "ops@example.com, team@example.com" {
		t.Fatalf("To=%q", gotBody.To)
	}
	if gotBody.Tag != "acme-bot" {
		t.Fatalf("Tag=%q", gotBody.Tag)
	}
}

func TestRelayClientHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(emailResponse{ErrorCode: 10, Message: "Unauthorized"})
	}))
	defer srv.Close()
	c := &RelayClient{HTTP: srv.Client()}
	err := c.Send(context.Background(), srv.URL, "bad", "noreply@example.com", []string{"a@b.c"}, "s", "t")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err=%v", err)
	}
}

func TestRelayClientRejectsEmptyRecipients(t *testing.T) {
	c := &RelayClient{}
	err := c.Send(context.Background(), "http://example", "t", "noreply@example.com", nil, "s", "b")
	if err == nil {
		t.Fatal("expected error")
	}
}
