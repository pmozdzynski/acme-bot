package acme

import (
	"fmt"
	"log"
	"strings"
)

// DNSRecordError means the caller has to add or correct a DNS record before a
// certificate can be issued. Its text is shown to clients as is.
type DNSRecordError struct{ msg string }

func (e *DNSRecordError) Error() string { return e.msg }

// challengeProblem is one _acme-challenge record that is not usable yet.
type challengeProblem struct {
	domain, name, target string
	got                  string // current CNAME target; empty when there is none
	cloudflare           bool   // the domain's DNS is at Cloudflare
}

func newDNSRecordError(problems []challengeProblem) *DNSRecordError {
	var b strings.Builder
	if len(problems) == 1 {
		p := problems[0]
		if p.got == "" {
			fmt.Fprintf(&b, "One DNS record is missing for %s.\n\nAdd this record where you manage DNS for that domain:\n", p.domain)
		} else {
			fmt.Fprintf(&b, "One DNS record for %s points to the wrong place.\n\nChange it where you manage DNS for that domain:\n", p.domain)
		}
	} else {
		fmt.Fprintf(&b, "%d DNS records are missing or wrong.\n\nAdd or correct these records where you manage DNS for each domain:\n", len(problems))
	}
	for _, p := range problems {
		fmt.Fprintf(&b, "\nType: CNAME\nName: %s\nTarget: %s\n", p.name, p.target)
		if p.cloudflare {
			b.WriteString("Proxy status: DNS only (your DNS is at Cloudflare)\n")
		}
		if p.got != "" {
			fmt.Fprintf(&b, "Now points to: %s\n", p.got)
		}
	}
	b.WriteString("\nThen wait a few minutes and try again. If the record is still not seen, your DNS provider " +
		"may need more time to publish it, sometimes up to an hour.\n" +
		"Keep the record afterwards, renewals need it too.\n\nStep by step: " + HelpIssueLEPath)
	return &DNSRecordError{msg: b.String()}
}

// explainLEError logs the full technical error and returns a text a client can
// act on. Errors it does not recognise are returned unchanged.
func explainLEError(domains []string, err error) error {
	if err == nil {
		return nil
	}
	names := strings.Join(domains, ", ")
	msg := err.Error()
	var text string
	switch {
	case strings.Contains(msg, "acme:error:rateLimited"):
		text = fmt.Sprintf("Let's Encrypt has temporarily limited requests for %s because there were too many recently. Please try again later.", names)
	case strings.Contains(msg, "acme:error:caa"):
		text = fmt.Sprintf("A CAA record in your DNS does not allow Let's Encrypt to issue for %s.\n\nAdd this record to the domain, wait a few minutes and try again:\n\nType: CAA\nTag: issue\nValue: letsencrypt.org", names)
	case strings.Contains(msg, "presenting token"), strings.Contains(msg, "dnsupdate"):
		text = fmt.Sprintf("We could not complete the DNS check for %s. Your request was not the problem. Please try again in a few minutes. If it keeps failing, contact the administrator; the details are in the server log.", names)
	default:
		return err
	}
	log.Printf("ERROR issue %s: %v", names, err)
	return fmt.Errorf("%s", text)
}
