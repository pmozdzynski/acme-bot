package authstore

import (
	"path/filepath"
	"testing"
)

func TestDeleteUserBlocksBuiltinAdminAllowsOtherLocalAdmin(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BootstrapAdmin("admin", "secret-admin-pass"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser("admin1", "secret-admin1-pass", RoleAdmin); err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteUser("admin", "admin"); err == nil {
		t.Fatal("expected self-delete to fail")
	}
	if err := s.DeleteUser("admin", "admin1"); err == nil {
		t.Fatal("expected builtin admin delete to fail")
	}
	if err := s.DeleteUser("admin1", "admin"); err != nil {
		t.Fatalf("other local admin should be deletable: %v", err)
	}
	if err := s.DeleteUser("admin", "someone"); err == nil {
		t.Fatal("expected builtin admin delete to fail")
	}

	users, err := s.ListUsers()
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].Username != "admin" {
		t.Fatalf("remaining users: %+v", users)
	}
	_ = filepath.Join(dir, "users.json")
}

func TestDeleteUserAllowsLocalNonAdmin(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BootstrapAdmin("admin", "secret-admin-pass"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser("bob", "secret-bob-pass", RoleUser); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser("bob", "admin"); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteTokenOnlyWhenRevoked(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := s.CreateToken("ci", "admin", []string{"zone-a"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.DeleteToken(tok.ID); err == nil {
		t.Fatal("active token must not be deleted")
	}
	if err := s.RevokeToken(tok.ID); err != nil {
		t.Fatal(err)
	}
	removed, err := s.DeleteToken(tok.ID)
	if err != nil {
		t.Fatal(err)
	}
	if removed.Name != "ci" {
		t.Fatalf("removed: %+v", removed)
	}
}

func TestDeleteUserAllowsADMirror(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BootstrapAdmin("admin", "secret-admin-pass"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureADUser("jane.doe", false, []string{"CN=Staff"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUserDisabled("jane.doe", true, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.EnsureADUser("jane.doe", false, nil); err == nil {
		t.Fatal("disabled AD user must not log in")
	}
	if err := s.SetUserDisabled("jane.doe", false, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteUser("jane.doe", "admin"); err != nil {
		t.Fatalf("delete AD mirror: %v", err)
	}
}
