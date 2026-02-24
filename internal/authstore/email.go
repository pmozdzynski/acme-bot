package authstore

import (
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// GetEmail loads auth/email.json.
func (s *Store) GetEmail() (EmailConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadEmail()
}

// SaveEmail persists email notification settings. Empty ServerToken keeps the
// previously stored token (write-only UI field).
func (s *Store) SaveEmail(cfg EmailConfig) error {
	cfg.APIURL = strings.TrimSpace(cfg.APIURL)
	cfg.From = strings.TrimSpace(cfg.From)
	cfg.PublicBaseURL = strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	cfg.ServerToken = strings.TrimSpace(cfg.ServerToken)

	if cfg.Enabled && cfg.APIURL == "" {
		return fmt.Errorf("api url is required when notifications are enabled")
	}
	if cfg.From == "" {
		cfg.From = DefaultEmailFrom
	}
	if _, err := mail.ParseAddress(cfg.From); err != nil {
		return fmt.Errorf("from: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	prev, err := s.loadEmail()
	if err != nil {
		return err
	}
	if cfg.ServerToken == "" {
		cfg.ServerToken = prev.ServerToken
	}
	return s.writeJSON(filepath.Join(s.dir, "email.json"), cfg)
}

// EmailReady reports whether notifications can be sent (enabled + token set).
func (c EmailConfig) EmailReady() bool {
	return c.Enabled && strings.TrimSpace(c.ServerToken) != "" && strings.TrimSpace(c.APIURL) != ""
}

func (s *Store) loadEmail() (EmailConfig, error) {
	var cfg EmailConfig
	if err := s.readJSON(filepath.Join(s.dir, "email.json"), &cfg); err != nil {
		if os.IsNotExist(err) {
			return EmailConfig{
				Enabled: false,
				From:    DefaultEmailFrom,
			}, nil
		}
		return EmailConfig{}, err
	}
	if strings.TrimSpace(cfg.From) == "" {
		cfg.From = DefaultEmailFrom
	}
	return cfg, nil
}

// GetCertNotifyState returns state for one cert (empty if unknown).
func (s *Store) GetCertNotifyState(certID string) (CertNotifyState, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadNotifyState()
	if err != nil {
		return CertNotifyState{}, err
	}
	st, ok := all.Certs[certID]
	if !ok {
		return CertNotifyState{ExpirySent: map[string]string{}}, nil
	}
	if st.ExpirySent == nil {
		st.ExpirySent = map[string]string{}
	}
	return st, nil
}

// PutCertNotifyState replaces state for one cert id.
func (s *Store) PutCertNotifyState(certID string, st CertNotifyState) error {
	certID = strings.TrimSpace(certID)
	if certID == "" {
		return fmt.Errorf("empty cert id")
	}
	if st.ExpirySent == nil {
		st.ExpirySent = map[string]string{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadNotifyState()
	if err != nil {
		return err
	}
	if all.Certs == nil {
		all.Certs = map[string]CertNotifyState{}
	}
	all.Certs[certID] = st
	return s.writeJSON(filepath.Join(s.dir, "notify_state.json"), all)
}

// ClearCertNotifyState removes state for a replaced/deleted cert.
func (s *Store) ClearCertNotifyState(certID string) error {
	certID = strings.TrimSpace(certID)
	if certID == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadNotifyState()
	if err != nil {
		return err
	}
	if all.Certs == nil {
		return nil
	}
	delete(all.Certs, certID)
	return s.writeJSON(filepath.Join(s.dir, "notify_state.json"), all)
}

// MarkExpirySent records that an expiry threshold email was sent.
func (s *Store) MarkExpirySent(certID, threshold string, at time.Time) error {
	st, err := s.GetCertNotifyState(certID)
	if err != nil {
		return err
	}
	if st.ExpirySent == nil {
		st.ExpirySent = map[string]string{}
	}
	st.ExpirySent[threshold] = at.UTC().Format(time.RFC3339)
	return s.PutCertNotifyState(certID, st)
}

// RecordRenewFailure increments the fail streak and returns the new streak.
func (s *Store) RecordRenewFailure(certID string) (int, error) {
	st, err := s.GetCertNotifyState(certID)
	if err != nil {
		return 0, err
	}
	st.FailStreak++
	if err := s.PutCertNotifyState(certID, st); err != nil {
		return 0, err
	}
	return st.FailStreak, nil
}

// MarkFailNotified records when a failure notification was sent.
func (s *Store) MarkFailNotified(certID string, at time.Time) error {
	st, err := s.GetCertNotifyState(certID)
	if err != nil {
		return err
	}
	st.LastFailNotifyAt = at.UTC().Format(time.RFC3339)
	return s.PutCertNotifyState(certID, st)
}

func (s *Store) loadNotifyState() (NotifyStateFile, error) {
	var all NotifyStateFile
	if err := s.readJSON(filepath.Join(s.dir, "notify_state.json"), &all); err != nil {
		if os.IsNotExist(err) {
			return NotifyStateFile{Certs: map[string]CertNotifyState{}}, nil
		}
		return NotifyStateFile{}, err
	}
	if all.Certs == nil {
		all.Certs = map[string]CertNotifyState{}
	}
	return all, nil
}
