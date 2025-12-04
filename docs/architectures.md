# Dual-issuer acme-bot - architectural design

`acme-bot` is the only certificate-issuance front door for operators and internal APIs.

Callers POST a CSR (or ask the bot to generate a key), choose **Let's Encrypt** or **AWS ACM ACME**, and receive a publicly trusted certificate. The bot is a Dockerized Go process. It never serves the public internet; CAs never connect inbound.

The first concrete consumer is on-prem TLS (appliances and similar): keep an existing private key,
submit a CSR (CN-only is fine for Let's Encrypt; prefer SAN when available), get a public cert.

This document is the target design. For what is actually implemented today, see the status table in the [README](../README.md).

## 1. What we keep vs what we change

**Keep**

- One bot, both CAs, caller picks issuer.
- Docker container as the first HTTP endpoint.
- Users/APIs send CSRs (default).
- AWS: if the validation CNAME is missing, return it so it can be inserted; then wait.
- Let's Encrypt: the bot writes DNS itself when the client is allowed.

**Change (older sketches that are unsafe or incorrect)**

- AWS CNAME is **not** an ACME DNS-01 challenge. It comes from the ACM **control plane** (`CreateAcmeDomainValidation` / `DescribeAcmeDomainValidation`). ACME runs only after that resource is `VALID`.
- Do **not** block `POST` while waiting. AWS first-time validation can take seconds to many hours (~72h timeout). Return `202` + an order; a worker waits; the client polls.
- Do **not** RFC2136-write the AWS CNAME (or parent `_acme-challenge` CNAMEs) into `example.com`. That zone is usually managed by separate tooling. Persistent records would fight it and need a dangerously broad TSIG policy.
- A single shared `api_token` is not enough. v1 is named API clients with domain and issuer allowlists.
- Keep **lego** (already in the Go API). Do not switch this product to Certbot. Lego is a maintained ACME library, not a custom protocol.

## 2. What the bot expects around it

- RFC2136/TSIG toward BIND: key file `/opt/acme/acme.key`, identical on the bot host and the BIND masters. Update policy is TXT-only on `acme.example.com`.
- `acme.example.com` zone and `named.conf` snippets live in `deploy/bind/`. The rest is parent-zone work: NS/CAA as needed, and per-host `_acme-challenge` CNAMEs.
- Age-encrypted keys: [cert-storage-age.md](cert-storage-age.md). Relevant only for generate-key orders.

## 3. System context

```mermaid
flowchart LR
  subgraph callers [Callers]
    human[Operator]
    api[Internal_API]
  end

  subgraph botHost [Internal_network]
    proxy[TLS_reverse_proxy]
    bot[acme_bot_container]
  end

  subgraph dns [Your_DNS]
    parent[Parent_zone_management]
    bind[BIND_ns1]
    pub[Public_resolvers]
  end

  subgraph cas [Certificate_authorities]
    le[Lets_Encrypt]
    acmApi[AWS_ACM_control_plane]
    acmAcme[AWS_ACME_directory]
  end

  human --> proxy
  api --> proxy
  proxy --> bot
  bot -->|"RFC2136 TSIG TXT"| bind
  bind --> pub
  parent -->|"parent zone CNAMEs CAA NS"| pub
  bot -->|"ACME DNS-01"| le
  le -->|"query TXT"| pub
  bot -->|"Create/Describe domain validation"| acmApi
  bot -->|"poll until VALID"| acmApi
  bot -->|"ACME finalize CSR"| acmAcme
```

No inbound from the internet to the bot. Let's Encrypt and AWS only query **public DNS**.

## 4. Runtime (Docker)

One container, one process, one persistent volume. systemd in `deploy/acme-bot.service` remains a non-Docker option.

```mermaid
flowchart TB
  subgraph ctr [acme-bot container]
    http[HTTP_API]
    worker[Order_worker]
    lego[lego_ACME]
    rfc[RFC2136_client]
    awsSdk[ACM_SDK]
    disk["/var/lib/acme-bot"]
    http --> worker
    worker --> lego
    worker --> rfc
    worker --> awsSdk
    worker --> disk
  end

  tsig["/opt/acme/acme.key"]
  cfg["config.yaml"]
  awsCred[AWS_IAM_credentials]
  eab[EAB_secret]
  tsig --> rfc
  cfg --> http
  awsCred --> awsSdk
  eab --> lego
```

- Listen `0.0.0.0:8443` inside the network; TLS terminates on the reverse proxy.
- Mounts: config, TSIG key (read-only), data dir, AWS credentials, EAB.
- Outbound: HTTPS to `acme-*.api.letsencrypt.org` and `acm-acme-enroll.<region>.api.aws`; DNS/53 to `203.0.113.10` and `203.0.113.20` for both TSIG updates and the propagation pre-check. Internal recursive DNS may not be usable here if it serves a split-horizon `example.com` without the `acme` delegation or the `_acme-challenge` CNAMEs.
- Restart must resume `pending_dns` orders from disk. v1 is a **single replica** (in-process worker).

## 5. Identity - named API clients

Not a user database. Humans and machines use the same HTTP API with a per-client bearer token.
Current (blocking) `/v1/certs` reference: [api.md](api.md). The orders API below is the longer-term target.

```mermaid
flowchart TD
  req[HTTP_request]
  tok[Bearer_token]
  hash[SHA256_lookup]
  client[Client_record]
  acl{issuer_and_domain_ACL}
  ok[Accept_create_order]
  deny[401_or_403]

  req --> tok --> hash --> client --> acl
  acl -->|match| ok
  acl -->|no match| deny
```

Each client has:

- `id`
- token stored as SHA-256 (never plaintext on disk after load)
- `issuers`: `letsencrypt`, `aws`, or both
- `domains`: exact names and/or suffixes (`*.svc.example.com`)
- `allow_generate_key` (default false)
- `allow_dns_write` (Let's Encrypt TXT in `acme.example.com`; default true for internal ops)

Reject names outside the allowlist **before** talking to any CA. Log `client_id`, order id, domains, issuer. Generate-key export is the widest door.

## 6. API and order state

Blocking `POST /v1/certs` is replaced by orders.

- `POST /v1/orders` - `issuer`, `domains`, and either `csr` (PEM) or `generate_key: true`. Returns `202`, order id, status, and `dns` instructions when needed.
- `GET /v1/orders/{id}` - poll.
- `GET /v1/certs`, `GET /v1/certs/{id}` - metadata including issuer.
- `GET /v1/certs/{id}/certificate` - cert + chain (always).
- `GET /v1/certs/{id}/export` - generate-key orders only.

```mermaid
stateDiagram-v2
  [*] --> pending_dns: POST /v1/orders
  pending_dns --> validating: required records visible
  pending_dns --> failed: timeout or ACL error
  validating --> issuing: CA accepts proof
  validating --> failed: CA or AWS INVALID
  issuing --> issued: cert stored
  issuing --> failed: finalize error
  issued --> [*]
  failed --> [*]
```

`pending_dns` is used for:

- AWS: persistent validation CNAME not yet in public DNS / AWS not yet `VALID`.
- Let's Encrypt: parent `_acme-challenge` CNAME missing, or (if `allow_dns_write` is false) the TXT the caller must publish.

Do not hold the HTTP request across this wait.

## 7. Let's Encrypt path

DNS-01 via BIND TSIG, TXT **only** in `acme.example.com`. Parent aliases are managed separately.

```mermaid
sequenceDiagram
  participant C as API_client
  participant B as acme_bot
  participant P as Public_DNS
  participant N as BIND_ns1
  participant LE as Lets_Encrypt

  C->>B: POST /v1/orders issuer=letsencrypt CSR
  B->>B: client ACL
  B->>P: lookup _acme-challenge.parent CNAME
  alt CNAME missing
    B-->>C: 202 pending_dns plus CNAME to add in parent zone
    loop poll
      B->>P: CNAME present?
    end
  end
  alt allow_dns_write
    B->>LE: new order DNS-01
    LE-->>B: token
    B->>N: RFC2136 TSIG UPSERT TXT in acme.example.com
    N->>P: AXFR / public
    B->>P: wait until TXT visible
    B->>LE: challenge ready
    LE->>P: query TXT
    LE-->>B: valid
    B->>LE: finalize CSR download cert
    B->>N: delete TXT
  else dns write not allowed
    B-->>C: 202 pending_dns plus TXT name and value
    loop poll
      B->>P: TXT visible?
    end
    B->>LE: challenge ready through finalize
  end
  B-->>C: issued certificate URL
```

Public names:

- Once, in the parent zone: `_acme-challenge.foo.example.com CNAME foo.acme.example.com.`
- Every issue (bot): `foo.acme.example.com TXT "<token>"` then delete.

Wildcard `*.foo` + `foo` share one parent CNAME and two TXT values at the same label.

Stay on Let's Encrypt **staging** until BIND + public CNAME work end to end.

CSR-in: lego `ObtainForCSR`. Generate-key: `Obtain`.

## 8. AWS ACM ACME path

Two planes. Do not model this as Let's Encrypt DNS-01.

```mermaid
sequenceDiagram
  participant C as API_client
  participant B as acme_bot
  participant ACM as AWS_ACM_API
  participant Pz as Parent_zone
  participant P as Public_DNS
  participant AE as AWS_ACME_directory

  C->>B: POST /v1/orders issuer=aws CSR
  B->>B: client ACL
  B->>ACM: Create or Describe AcmeDomainValidation
  ACM-->>B: CNAME name and value plus status
  alt status not VALID
    B-->>C: 202 pending_dns plus exact CNAME
    C->>Pz: insert persistent CNAME
    Pz->>P: publish
    loop poll
      B->>P: CNAME matches?
      B->>ACM: status VALID?
    end
  end
  B->>AE: ACME register EAB if needed
  B->>AE: new order PRE_APPROVED no DNS-01
  B->>AE: finalize CSR
  AE-->>B: cert plus chain
  B-->>C: issued certificate URL
  Note over P: CNAME stays forever
```

**Control plane (IAM):** create the domain validation if this name is new on the shared endpoint; otherwise describe it. Default scope: **exact domain only**. Wildcards/subdomains only if the order asked and the client is allowed. No Route 53. IAM: those ACM ACME APIs only.

**Data plane (ACME):** lego against the endpoint directory URL with EAB from secrets. No DNS-01 provider. Submit CSR; download cert. Private key never goes to AWS.

The CNAME is **permanent**. Removing it later makes renewals fail even if the domain was previously `VALID`.

Renewal: no new DNS if the CNAME remains. CSR-in renew = same client POSTs a CSR again. Generate-key renew is an unattended worker.

### Open questions before implementing the AWS issuer

Verify these against a real endpoint; AWS has no staging equivalent, so every test issues a
real publicly trusted certificate.

- **CSR shape for AWS?** Requires SAN **and** CN-only subject DN (proven
  against a real endpoint: same key+SAN, `C=GB` fails; CN-only subject works).
  Let's Encrypt accepts CN-only and `C=GB`. acme-bot rejects bad AWS CSRs before
  finalize. See [csr-san-issuers.md](../internal/ui/docs/csr-san-issuers.md)
  (UI `/ui/help/csr-aws`).
- **Key algorithm allow-list.** Endpoints are created with explicit `AllowedKeyAlgorithms`,
  documented as `RSA_2048`, `EC_prime256v1`, `EC_secp384r1`. An existing
  **RSA 4096** key may be refused outright, which no CSR edit can work around.
- **CSR digest must match the key type**: `SHA256WithRSA` for RSA, `ecdsa-with-SHA384` for
  P-384. Mismatches fail obscurely rather than with a clear error.
- **Finalize can take up to 2 minutes**, well past the 30-90s default in most ACME clients.

## 9. DNS ownership

```mermaid
flowchart TB
  subgraph parentOwned [Parent_zone_static]
    caa[CAA letsencrypt.org and Amazon]
    ns[NS acme.example.com to ns1 ns2]
    leCname["_acme-challenge host CNAME to acme zone"]
    awsCname["_hash.host CNAME to acm-validations.aws"]
  end

  subgraph bindDyn [BIND_dynamic_TSIG]
    txt["TXT in acme.example.com short lived"]
  end

  subgraph botNever [Bot_must_not_write]
    parentA[A_NS_in_example.com]
    awsDyn[AWS CNAME via RFC2136]
  end

  parentOwned --> pub[Public_DNS]
  bindDyn --> pub
  botNever -.->|"never written by the bot"| pub
```

- **Parent zone (managed separately):** CAA, `acme` NS, per-host `_acme-challenge` CNAME, AWS validation CNAME
- **acme-bot TSIG:** TXT under `acme.example.com` only (`grant le-acme. zonesub TXT`)
- **Nobody via TSIG:** AWS hashes in `example.com`, A/NS in parent

Parent-zone records are never written by the bot: NS delegation and CAA for **both** CAs, plus per-host `_acme-challenge` CNAMEs.

## 10. Key custody

```mermaid
flowchart LR
  subgraph csrIn [CSR_in_default]
    userKey[Caller_private_key]
    csr[CSR_PEM]
    bot1[acme_bot]
    cert1[cert plus chain]
    userKey --> csr --> bot1 --> cert1
  end

  subgraph gen [Generate_key_opt_in]
    bot2[acme_bot]
    leaf[leaf_key_age_sealed]
    cert2[cert plus chain]
    bot2 --> leaf
    bot2 --> cert2
  end
```

- **CSR-in (default):** bot stores CSR (public) + cert/chain. No `key.pem`. Suits appliances: keep the existing key, submit a new CSR with SAN.
- **Generate-key (opt-in, `allow_generate_key`):** bot creates the key and age-encrypts it to ops recipients so export returns `private_key_age` ([cert-storage-age.md](cert-storage-age.md)).
- ACME **account** keys stay unencrypted on the volume (must be used unattended). EAB and API tokens are secrets, not git.

## 11. Config sketch

```yaml
listen: "0.0.0.0:8443"
email: "hostmaster@example.com"
data_dir: "/var/lib/acme-bot"
default_issuer: aws

clients:
  - id: svc-ops
    token_sha256: "..."
    issuers: [letsencrypt, aws]
    domains: ["portal.svc.example.com", "*.svc.example.com"]
    allow_generate_key: false
    allow_dns_write: true

letsencrypt:
  staging: true

aws:
  directory: "https://acm-acme-enroll.eu-west-1.api.aws/<endpoint-id>/directory"
  endpoint_arn: "arn:aws:acm:..."
  eab_kid: "..."
  eab_hmac_key: "..."   # secret

dns:
  nameservers: ["203.0.113.10:53", "203.0.113.20:53"]  # dual-master TSIG
  tsig_file: "/opt/acme/acme.key"
  zone_acme: "acme.example.com"
  zone_parent: "example.com"
  propagation_timeout: 2m
  aws_validation_timeout: 72h

store:
  key_recipients:
    - age1...
```

## 12. Implementation order

1. Docker + volume + API clients + async orders + CSR-in on the existing Let's Encrypt path.
2. If parent `_acme-challenge` CNAME is missing, return it and wait.
3. AWS control plane + poll `VALID` + lego EAB issue.
4. Age-seal generate-key material; then auto-renew.

Do not treat AWS as working until Let's Encrypt **staging** works end to end against real BIND TXT and a public parent `_acme-challenge` CNAME.
