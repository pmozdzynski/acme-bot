# Issue a Let's Encrypt certificate (step by step)

End-to-end path for DNS-01: publish the parent `_acme-challenge` CNAME → confirm CAA → issue in acme-bot (bot writes short-lived TXT under `acme.example.com` via TSIG).

CSR notes (LE is flexible; AWS is stricter): [CSR help](/ui/help/csr-aws). Generate-key: [Generate-key](/ui/help/generate-key). HTTP API: [API](/ui/help/api).

## How DNS-01 works here

1. You publish a **permanent** CNAME in the **parent** zone:
   `_acme-challenge.<hostname>  CNAME  <label>.acme.example.com.`
2. On Issue, the bot writes a short-lived **TXT** under `acme.example.com` (TSIG). Let's Encrypt follows the CNAME and reads that TXT.
3. After validation the TXT is removed. **Leave the CNAME in place** forever (renewals need it).

Names under the ACME zone itself (e.g. `acme.example.com`) need **no** parent CNAME; the bot writes TXT directly in that zone.

## 1. Pick the hostname and allowlist

1. Confirm the FQDN is on a Certificate access allowlist for your account (or you are admin).
2. For names **outside** your own DNS (external registrar): Admin → Certificate access → tick **Externally managed DNS** on that allowlist, and set **External DNS resolvers** (e.g. internal recursive `192.0.2.53`) so the bot can see your CNAME. TXT is still written only under `acme.example.com`.

## 2. Publish the challenge CNAME

Example for `app.example.com`:

```text
_acme-challenge.app.example.com.  IN  CNAME  app.acme.example.com.
```

| Domain | Where to publish |
|---|---|
| Your parent zone (e.g. `*.example.com`) | Your authoritative DNS |
| External (registrar DNS) | That domain’s authoritative DNS; enable Externally managed DNS on the allowlist |

acme-bot does **not** write this CNAME. It only writes TXT under `acme.example.com`.

Also ensure **CAA** allows Let's Encrypt (`letsencrypt.org`). Keep Amazon CAA too if you also use AWS.

Wait for propagation. The Issue form pre-checks the CNAME via ACME BIND resolvers (or Admin external resolvers for external names).

## 3. Issue the certificate in acme-bot

1. Open **Issue certificate**, set issuer to **Let's Encrypt**.
2. Either:
   - **CSR-in (preferred):** paste a CSR with **CN-only subject + SAN** (same shape as AWS; see [CSR help](/ui/help/csr-aws)). You keep the private key; auto-reissue reuses the CSR.
   - **Domains only:** tick “I do not have a CSR”, enter the FQDN(s); the bot generates an EC key and age-seals it. Export `key.pem.age` and decrypt offline; each renew mints a new key.
3. Click **Issue**. DNS-01 usually finishes in one to a few minutes.

If staging is on in config (`letsencrypt.staging: true`), you get a staging certificate (not publicly trusted). Production config should use staging `false`.

## 4. After issue

1. Prefer the short **alias** from the cert detail / API response (survives auto-reissue).
2. CSR-in: install fullchain on the consumer; private key stays where you generated it (e.g. Ansible vault).
3. Generate-key: export, decrypt with your age identity, deploy key + fullchain; repeat after each auto-reissue.

## Checklist

- [ ] Name allowed on your Certificate access allowlist
- [ ] `_acme-challenge` CNAME published and left in place
- [ ] External names: Externally managed DNS + External DNS resolvers set
- [ ] CAA allows Let's Encrypt
- [ ] Issuer set to Let's Encrypt on Issue
- [ ] CSR-in or domains-only filled
- [ ] Issued successfully; alias saved for export / renew tracking

## Related

- AWS path (no DNS-01 TXT): [AWS issue steps](/ui/help/issue-aws)
- API: [HTTP API](/ui/help/api)
