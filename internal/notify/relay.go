package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// RelayClient posts Postmark-shaped JSON to an HTTP mail relay.
type RelayClient struct {
	HTTP *http.Client
}

type emailRequest struct {
	From     string `json:"From"`
	To       string `json:"To"`
	Subject  string `json:"Subject"`
	TextBody string `json:"TextBody"`
	Tag      string `json:"Tag,omitempty"`
}

type emailResponse struct {
	ErrorCode int    `json:"ErrorCode"`
	Message   string `json:"Message"`
	MessageID string `json:"MessageID"`
}

func (c *RelayClient) httpClient() *http.Client {
	if c != nil && c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// Send posts one email. to must be non-empty; addresses are comma-joined.
func (c *RelayClient) Send(ctx context.Context, apiURL, token, from string, to []string, subject, textBody string) error {
	apiURL = strings.TrimSpace(apiURL)
	token = strings.TrimSpace(token)
	from = strings.TrimSpace(from)
	if apiURL == "" {
		return fmt.Errorf("email api url empty")
	}
	if token == "" {
		return fmt.Errorf("email server token empty")
	}
	if from == "" {
		return fmt.Errorf("email from empty")
	}
	cleaned := make([]string, 0, len(to))
	seen := map[string]struct{}{}
	for _, addr := range to {
		addr = strings.TrimSpace(addr)
		if addr == "" {
			continue
		}
		key := strings.ToLower(addr)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		cleaned = append(cleaned, addr)
	}
	if len(cleaned) == 0 {
		return fmt.Errorf("no recipients")
	}

	body, err := json.Marshal(emailRequest{
		From:     from,
		To:       strings.Join(cleaned, ", "),
		Subject:  subject,
		TextBody: textBody,
		Tag:      "acme-bot",
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, apiURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Server-Token", token)

	res, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))

	var parsed emailResponse
	_ = json.Unmarshal(raw, &parsed)

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		msg := strings.TrimSpace(parsed.Message)
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		if msg == "" {
			msg = res.Status
		}
		return fmt.Errorf("mail relay HTTP %d: %s", res.StatusCode, msg)
	}
	if parsed.ErrorCode != 0 {
		msg := strings.TrimSpace(parsed.Message)
		if msg == "" {
			msg = fmt.Sprintf("ErrorCode %d", parsed.ErrorCode)
		}
		return fmt.Errorf("mail relay: %s", msg)
	}
	return nil
}
