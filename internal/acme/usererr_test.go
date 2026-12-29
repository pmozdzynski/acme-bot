package acme

import (
	"errors"
	"net"
	"strings"
	"testing"

	"example.com/acme-bot/internal/authstore"
	"example.com/acme-bot/internal/config"
	"github.com/miekg/dns"
)

// dnsServer answers CNAME queries from records; a "SERVFAIL" value fails.
func dnsServer(t *testing.T, records map[string]string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(q)
		name := q.Question[0].Name
		switch target, ok := records[name]; {
		case target == "SERVFAIL":
			m.Rcode = dns.RcodeServerFailure
		case ok:
			m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 1}, Target: target}}
		default:
			m.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	return pc.LocalAddr().String()
}

func issuerWithDNS(t *testing.T, records map[string]string) *Issuer {
	t.Helper()
	as, err := authstore.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := as.SaveDNSCheck(authstore.DNSCheckConfig{ExternalResolvers: []string{dnsServer(t, records)}}); err != nil {
		t.Fatal(err)
	}
	return &Issuer{auth: as, cfg: &config.Config{DNS: config.DNSConfig{ZoneAcme: "acme.example.net", ZoneParent: "acme.example.net"}}}
}

func TestMissingCNAMEMessage(t *testing.T) {
	i := issuerWithDNS(t, map[string]string{
		"_acme-challenge.good.example.com.":  "good.example.com.acme.example.net.",
		"_acme-challenge.wrong.example.com.": "elsewhere.example.org.",
		"_acme-challenge.down.example.com.":  "SERVFAIL",
	})
	// No allowlist exists here: outside names are always checked.
	if err := i.ensureChallengeCNAMEs([]string{"good.example.com", "x.acme.example.net"}); err != nil {
		t.Fatalf("valid names refused: %v", err)
	}

	var rec *DNSRecordError
	err := i.ensureChallengeCNAMEs([]string{"demo.example.com", "*.demo.example.com"})
	if !errors.As(err, &rec) {
		t.Fatalf("want DNSRecordError, got %v", err)
	}
	for _, want := range []string{
		"One DNS record is missing for demo.example.com.", "Type: CNAME",
		"Name: _acme-challenge.demo.example.com\n", "Target: demo.example.com.acme.example.net\n", HelpIssueLEPath,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in:\n%s", want, err)
		}
	}
	if n := strings.Count(err.Error(), "Type: CNAME"); n != 1 {
		t.Errorf("wildcard and base name share one record, got %d", n)
	}
	for _, jargon := range []string{"lego", "TSIG", "BIND", "REFUSED", "resolvers"} {
		if strings.Contains(err.Error(), jargon) {
			t.Errorf("client text must not mention %q", jargon)
		}
	}

	err = i.ensureChallengeCNAMEs([]string{"wrong.example.com"})
	if !errors.As(err, &rec) || !strings.Contains(err.Error(), "Now points to: elsewhere.example.org") {
		t.Errorf("wrong target: %v", err)
	}

	err = i.ensureChallengeCNAMEs([]string{"down.example.com"})
	if err == nil || errors.As(err, &rec) || !strings.Contains(err.Error(), "try again") {
		t.Errorf("a failed lookup must not be reported as a missing record: %v", err)
	}
}

func TestExplainLEError(t *testing.T) {
	for raw, want := range map[string]string{
		"acme: error presenting token: dnsupdate: failed to insert: code=REFUSED": "could not complete the DNS check for a.example.com",
		"429 :: urn:ietf:params:acme:error:rateLimited :: too many":               "temporarily limited",
		"403 :: urn:ietf:params:acme:error:caa :: CAA record prevents issuance":   "Value: letsencrypt.org",
	} {
		got := explainLEError([]string{"a.example.com"}, errors.New(raw)).Error()
		if !strings.Contains(got, want) || strings.Contains(got, raw) {
			t.Errorf("%s: got %q", raw, got)
		}
	}
	other := errors.New("something else")
	if explainLEError(nil, other) != other {
		t.Error("unknown errors must stay visible")
	}
}

// Made by the openssl on macOS (LibreSSL), which writes the curve parameters
// out in full unless ec_param_enc:named_curve is given.
const macOSExplicitECCSR = `-----BEGIN CERTIFICATE REQUEST-----
MIIByTCCAXACAQAwGjEYMBYGA1UEAwwPYXBwLmV4YW1wbGUuY29tMIIBSzCCAQMG
ByqGSM49AgEwgfcCAQEwLAYHKoZIzj0BAQIhAP////8AAAABAAAAAAAAAAAAAAAA
////////////////MFsEIP////8AAAABAAAAAAAAAAAAAAAA///////////////8
BCBaxjXYqjqT57PrvVV2mIa8ZR0GsMxTsPY7zjw+J9JgSwMVAMSdNgiG5wSTamZ4
4ROdJreBn36QBEEEaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpZP40Li
/hp/m47n60p8D54WK84zV2sxXs7LtkBoN79R9QIhAP////8AAAAA//////////+8
5vqtpxeehPO5ysL8YyVRAgEBA0IABD/hb+1zURgmmXOguzuBJ1qKgKTsD2srbywO
5fKiIKqluet8BQZOozWwUQTNyEn7rbhNrnuVSWsN8hW9vVcpSqSgADAKBggqhkjO
PQQDAgNHADBEAiAc48WLIUutbI7NY0QVVn2CHNz765vBd+dYOlf6SDXU7QIgG3mB
HzPaEw6C7ITozv1mDtK5pH/uh9SY/p8bv7kKwu4=
-----END CERTIFICATE REQUEST-----
`

func TestParseCSRExplainsMacOSKeyFormat(t *testing.T) {
	_, err := ParseCSR(macOSExplicitECCSR)
	if err == nil || !strings.Contains(err.Error(), "ec_param_enc:named_curve") {
		t.Fatalf("got %v", err)
	}
}
