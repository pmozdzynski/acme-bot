# Issue an AWS ACM ACME certificate (step by step)

End-to-end path: pre-approve the domain in ACM → copy the CNAME → publish DNS → wait **VALID** → issue in acme-bot.

CSR shape rules (SAN + CN-only subject): [CSR help](/ui/help/csr-aws). Let's Encrypt path: [LE issue steps](/ui/help/issue-le).

## 1. Pre-approve the domain in ACM

1. Check the domain does **not** already have a validation on your ACM ACME endpoint. If it does, skip to DNS / `VALID` as needed; do not add a duplicate.
2. Otherwise create a domain validation for it (`CreateAcmeDomainValidation`), with whichever tool you manage AWS with. Allow the **exact domain** only, unless you intentionally want subdomains or wildcards.

## 2. Copy the CNAME

Read the validation back (`DescribeAcmeDomainValidation`) and copy the permanent CNAME **name** and **value**. Creating the validation does **not** wait for `VALID`.

## 3. Publish the CNAME in authoritative DNS

Leave this record forever. Removing it later breaks renewals.

| Domain | Where to publish |
|---|---|
| Your parent zone (e.g. `*.example.com`) | Your authoritative DNS |
| External (e.g. `test.com`) | That domain’s registrar / authoritative DNS host |

Also ensure **CAA** allows Amazon (and Let's Encrypt if you keep both).

acme-bot does **not** write this CNAME.

## 4. Wait until status is `VALID`

Check the domain validation in AWS ACM until Status = **VALID**.

Until then, acme-bot fails with `rejectedIdentifier` / *No valid domain validation for identifiers*.

Validation can take from minutes up to ~72h if DNS is wrong or lagged. Revoking a certificate does **not** remove domain validation.

## 5. Issue the certificate in acme-bot

1. Open **Issue certificate**, set issuer to **AWS ACM ACME**.
2. Either:
   - **CSR-in (preferred):** paste a CSR with CN-only subject and a matching SAN (same shape for LE; see [CSR help](/ui/help/csr-aws)). You keep the private key; auto-reissue reuses the CSR (same key).
   - **Domains only:** tick “I do not have a CSR”, enter the FQDN; the bot generates an EC key and age-seals it to `store.key_recipients` (config). Export `key.pem.age` and decrypt offline; each renew mints a new key.
3. Click **Issue**.

If a reverse proxy sits in front of the bot, allow a long read timeout (AWS finalize can take up to ~2-3 minutes).

## Checklist

- [ ] Domain validation exists on the ACM ACME endpoint (new or reused)
- [ ] CNAME name/value copied
- [ ] CNAME published and left in place
- [ ] CAA allows Amazon
- [ ] Domain validation Status = **VALID**
- [ ] CSR shape OK (if CSR-in) or domains-only form filled
- [ ] Issued in acme-bot with issuer AWS
