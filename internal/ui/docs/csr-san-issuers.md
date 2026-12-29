# CSR shape - Let's Encrypt vs AWS ACM ACME

When you paste a CSR into acme-bot (API or UI), the bot **does not rewrite** it.

## Recommended for both issuers

Use one CSR shape everywhere:

1. **CN-only subject** - `/CN=name` only (no `C=`, `O=`, `OU=`, …)
2. **SAN present** - at least `subjectAltName=DNS:name` (same name as CN is enough; add more DNS SANs for multi-name certs)

That works for **AWS ACM ACME** and **Let's Encrypt**. Bot **generate-key** (no CSR) builds the same shape.

Most operators already have a key (vault, appliance, existing TLS). Start with **Create the CSR** below. Open the next block only if you still need to mint a key.

<details>
<summary><strong>I do not have a private key yet</strong> (optional)</summary>

Keep the private key offline; paste only the CSR into acme-bot.

Prefer PKCS#8 (`-----BEGIN PRIVATE KEY-----`) via `genpkey`. Both forms work with `openssl req` and acme-bot CSR-in.

EC P-256 (same curve as bot generate-key; fine for AWS and LE). Keep the `named_curve` option: without it the `openssl` included with macOS writes a key format that is refused.

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 \
  -pkeyopt ec_param_enc:named_curve -out web.example.com.key
chmod 600 web.example.com.key
```

RSA-2048 (also fine if the AWS endpoint allows `RSA_2048`):

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out web.example.com.key
chmod 600 web.example.com.key
```

Note: bot **generate-key** still writes SEC1 `-----BEGIN EC PRIVATE KEY-----` internally; that is equivalent for TLS. For CSR-in keys you create yourself, use `genpkey` above.

</details>

### Create the CSR

CN = `web.example.com`, two SANs (`web` + `www.web`):

```bash
openssl req -new -key web.example.com.key \
  -subj "/CN=web.example.com" \
  -addext "subjectAltName=DNS:web.example.com,DNS:www.web.example.com" \
  -out web.example.com.csr
```

Single-name certs: one DNS SAN equal to CN is enough.

### Check before paste

```bash
openssl req -in web.example.com.csr -noout -subject -nameopt RFC2253
openssl req -in web.example.com.csr -noout -text | grep -A2 "Subject Alternative Name"
```

Expect subject `CN=web.example.com` (no `C=`) and:

```text
X509v3 Subject Alternative Name:
    DNS:web.example.com, DNS:www.web.example.com
```


## Why not use `C=GB` / `O=…`?

**AWS** rejects extra subject DN attributes (proven: same key + SAN, `C=GB` fails finalize; CN-only works). acme-bot rejects those CSRs for issuer `aws` before calling Amazon.

**Let's Encrypt** would accept `C=GB`, but there is no benefit for acme-bot: stick to CN-only + SAN so the same CSR (and the same docs) work for both CAs.

| Issuer | Bot / CA if you add `C=`/`O=` | Bot / CA if CN-only + SAN |
|---|---|---|
| **AWS ACM ACME** | Rejected | Works |
| **Let's Encrypt** | Usually works | Works |

## Bot checks (AWS only)

On `ObtainForCSR` with issuer `aws`, acme-bot validates before calling Amazon:

1. At least one `subjectAltName` DNS name
2. CN-only subject (no `C=`, `O=`, `OU=`, `L=`, `ST=`, street, postal code, serialNumber)

Failures return immediately (Issue UI does not show “Talking to Amazon…”). Let's Encrypt skips these checks; the Issue form still shows an AWS-only hint under the CSR field when Amazon is selected.

## Pre-approve the domain (required before AWS issue)

AWS returns `rejectedIdentifier` when the name is not **VALID** on the shared ACM ACME endpoint.

Walkthrough: [Issue an AWS certificate](/ui/help/issue-aws).

## Why AWS failures looked like timeouts

AWS finalize can take up to ~2 minutes. A bad CSR (no SAN, or extra DN attrs) often sits in `processing` then becomes `invalid` / `unauthorized`. Lego surfaces that as `certificate: time limit exceeded`. Nginx needs a long `proxy_read_timeout` (e.g. 300s) so the UI does not 504 while waiting on a *valid* CSR.

## Appliances that emit `/C=../CN=…` without SAN

Regenerate from the same private key with CN-only subject and an explicit SAN (OpenSSL example above), or use bot generate-key. Do not paste the appliance CSR for AWS; for LE it might work, but CN-only + SAN is still the path to keep.
