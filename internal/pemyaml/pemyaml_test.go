package pemyaml

import (
	"strings"
	"testing"
)

func TestFullchainVarName(t *testing.T) {
	got := FullchainVarName([]string{"intranet.example.com"}, "XHDFHAS")
	want := "nginx_tls_intranet_example_com_fullchain"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
	if FullchainVarName(nil, "ab-cd") != "nginx_tls_ab_cd_fullchain" {
		t.Fatalf("alias fallback: %q", FullchainVarName(nil, "ab-cd"))
	}
}

func TestAsYAMLIndent(t *testing.T) {
	pem := "-----BEGIN CERTIFICATE-----\nABC\n-----END CERTIFICATE-----\n"
	got := AsYAML("nginx_tls_example_com_fullchain", pem)
	want := "" +
		"nginx_tls_example_com_fullchain: |\n" +
		"  -----BEGIN CERTIFICATE-----\n" +
		"  ABC\n" +
		"  -----END CERTIFICATE-----\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(got, "\t") {
		t.Fatal("tabs not allowed")
	}
}
