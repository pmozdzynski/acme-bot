package authstore

import "testing"

func TestSaveRenewValidatesBefore(t *testing.T) {
	s, err := New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRenew(RenewConfig{Enabled: true, LetsEncryptBefore: "nope"}); err == nil {
		t.Fatal("expected invalid duration error")
	}
	if err := s.SaveRenew(RenewConfig{Enabled: true, LetsEncryptBefore: "14d"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.GetRenew()
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enabled || got.LetsEncryptBefore != "14d" {
		t.Fatalf("%+v", got)
	}
	d, on, err := s.EffectiveRenewBefore(0)
	if err != nil || !on || d.Hours() != 14*24 {
		t.Fatalf("effective: %v on=%v err=%v", d, on, err)
	}
}
