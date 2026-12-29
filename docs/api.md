# acme-bot HTTP API

Bearer-token JSON API for issuing and exporting certificates. Base URL in production:

`https://acme.example.com`

Local smoke uses `http://127.0.0.1:8443`. All `/v1/*` routes require `Authorization: Bearer …`.
`GET /healthz` is open (no token).

UI help (same content when deployed): `/ui/help/api`. Related: [cert storage / age](cert-storage-age.md), [generate-key](../internal/ui/docs/generate-key.md), [CSR shape LE vs AWS](csr-san-issuers.md).

## What the API can and cannot do

| Action | API | Notes |
|---|---|---|
| Issue (generate-key) | `POST /v1/certs` with `domains` | Bot mints EC key, seals with age |
| Issue (CSR-in) | `POST /v1/certs` with `csr` | Caller keeps private key |
| List certificates | `GET /v1/certs` | Filtered by token allowlists |
| Get metadata | `GET /v1/certs/{id-or-alias}` | Prefer short `alias` |
| Export / pull PEMs | `GET /v1/certs/{id-or-alias}/export` | Fullchain; age key if generate-key |
| Health | `GET /healthz` | No auth |
| Auto-reissue | Background worker | Not an API call; preserves `alias` |
| Manual reissue / replace CSR | `POST /v1/certs/{id-or-alias}/reissue` | Preserves `alias`; optional new `csr` |
| Revoke at CA | **UI only** (or `revoke_old` on admin reissue) | Admin → cert detail |
| Delete locally | **UI only** | Admin → cert detail |
| Manage users / allowlists / tokens | **UI only** | Admin pages |

YAML `clients` / `internal/auth` are **not** used for `/v1` auth today.

## Authentication

```http
Authorization: Bearer <token>
```

| Token source | Scope |
|---|---|
| Config `api_token` | Admin: all domains / all certs on this bot |
| UI API tokens | Limited to selected Certificate access allowlists |

**Scoped tokens:** create them at **`/ui/admin/tokens`** (Admin → API tokens). For each token you must select one or more **Certificate access** allowlists. The bearer may only issue/list/get/export names covered by those allowlists. A token with no matching allowlist for the requested names gets `403`. Create/rotate shows the plaintext once; it cannot be retrieved again. Scoped tokens cannot revoke or delete.

If `api_token` is empty there is no admin bearer: only Admin → API tokens work, and any other token gets `401`.

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `GET` | `/healthz` | none | Liveness |
| `GET` | `/v1/certs` | Bearer | List metadata |
| `POST` | `/v1/certs` | Bearer | Issue (blocking) |
| `GET` | `/v1/certs/{id}` | Bearer | One cert metadata (`id` or `alias`) |
| `GET` | `/v1/certs/{id}/export` | Bearer | Pull leaf, chain, optional key material |
| `POST` | `/v1/certs/{id}/reissue` | Bearer | Reissue; optional new CSR (keeps `alias`) |

There is no `POST /v1/orders` yet (designed only). Issue is synchronous and can take minutes (LE DNS-01 or AWS enrollment).

### `GET /healthz`

```json
{ "ok": true, "staging": false, "zone": "acme.example.com", "time": "…" }
```

`staging` reflects Let's Encrypt staging mode from config.

## Issue: `POST /v1/certs`

`Content-Type: application/json`. Choose **exactly one** issue model:

1. **Generate-key:** `domains` (required). Optional `age_recipients`.
2. **CSR-in:** `csr` (PEM string). Optional `domains` (must match CSR names exactly if set). `age_recipients` is ignored.

Common field:

| Field | Type | Meaning |
|---|---|---|
| `issuer` | string | `"aws"` or `"letsencrypt"`. Omit to use server default (**aws** / Amazon unless config says otherwise) |
| `domains` | string[] | FQDNs for generate-key (and optional CSR check). **Multi-SAN:** list every name |
| `csr` | string | PEM CSR for CSR-in (multi-SAN = multiple DNS SANs in the CSR) |
| `age_recipients` | string[] | `age1…` public keys (generate-key only) |

Success: `201` with `id`, `alias`, `domains`, `has_key`, `key_sealed`, `requested_by`, `issued_at`, `expires_at`, `export_url`.

Prefer storing **`alias`** (short stable code). After auto-reissue the timestamped `id` changes; `alias` does not.

### Multi-SAN

Multi-SAN is supported. Every name in `domains` or in the CSR must be allowed for the token (or any name if using admin `api_token`).

Generate-key example (apex + wildcard often share one `_acme-challenge` CNAME for LE):

```json
{
  "issuer": "letsencrypt",
  "domains": [
    "*.apps.k8s.example.com",
    "apps.k8s.example.com"
  ]
}
```

CSR-in: put all names in `subjectAltName` (and usually CN = one of them). Optional JSON `domains` must match the CSR name set exactly if provided.

An **active** cert with the **exact same name set** returns `409`. A different set that overlaps some SANs is allowed.

### Generate-key example

```bash
export BASE=https://acme.example.com
export TOKEN='…'   # from /ui/admin/tokens (allowlists must cover these names)

curl -sS -X POST "$BASE/v1/certs" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "issuer": "aws",
    "domains": ["app.example.com"],
    "age_recipients": ["age1…"]
  }'
```

- `"has_key": true`, key stored only as `key.pem.age`.
- Export includes `private_key_age` (armored). Decrypt offline; the bot cannot decrypt.
- Each auto-reissue mints a **new** key sealed to the same recipients recorded on the cert.

### CSR-in example (preferred when you keep the key)

```bash
openssl req -new -key /path/to/privkey.pem \
  -subj "/CN=app.example.com" \
  -addext "subjectAltName=DNS:app.example.com" \
  -out /tmp/app.csr

jq -Rs '{issuer:"aws", csr: .}' /tmp/app.csr | curl -sS -X POST "$BASE/v1/certs" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  --data-binary @-
```

- `"has_key": false`. Export has `certificate`, `issuer`, `fullchain`, `csr`; no private key.
- Auto-reissue reuses the stored CSR (same keypair). Refresh fullchain on the consumer only.

## Amazon (aws) vs Let's Encrypt

| | `issuer: "aws"` | `issuer: "letsencrypt"` |
|---|---|---|
| Product | AWS ACM ACME | Let's Encrypt |
| DNS-01 / TXT | No. Domain must already be **VALID** in ACM (pre-approved CNAME in the parent zone) | Yes. Bot writes TXT under `acme.example.com` via TSIG |
| Parent `_acme-challenge` CNAME | Not used for ACME DNS-01 | Required for names under `example.com` (published in the parent zone), except names under the ACME zone itself |
| CSR subject | Prefer **CN-only + SAN** (required; bot rejects `C=`/`O=`/… and missing SAN) | Prefer **CN-only + SAN** (same shape; works for LE too) |
| Staging | N/A (AWS enrollment) | `letsencrypt.staging` in config |
| Default when `issuer` omitted | Server `default_issuer` (product default **aws**) | |

Omit `issuer` or set `"aws"` for Amazon. Use `"letsencrypt"` only when you need LE.

CSR rules: [csr-san-issuers.md](csr-san-issuers.md) (UI `/ui/help/csr-aws`). Walkthroughs: UI `/ui/help/issue-aws` (Amazon), `/ui/help/issue-le` (Let's Encrypt).

## Age keys: built-in vs custom (API)

Applies to **generate-key** only. Callers send **public** `age1…` keys only. Never send a private age identity to the bot.

| Mode | How | Who can decrypt |
|---|---|---|
| **Built-in (config)** | Omit `age_recipients` | Recipients in `store.key_recipients` (config) |
| **Custom (per request)** | Pass `"age_recipients": ["age1…", …]` | Exactly those public keys (replaces config list for this issue) |

Resolved recipients are stored on the cert (`meta.json` → `age_recipients`). Auto-reissue seals the new key to **that same list**. Config `store.key_recipients` is used again only if the stored list is empty.

Decrypt after export:

```bash
curl -sS -H "Authorization: Bearer $TOKEN" \
  "$BASE/v1/certs/$ALIAS/export" | jq -r .private_key_age \
  | age -d -i ~/.config/age/age.key > key.pem
```

Background: [cert-storage-age.md](cert-storage-age.md), UI `/ui/help/generate-key`.

## List, get, export (pull)

```bash
# List (scoped tokens see only allowlisted certs)
curl -sS -H "Authorization: Bearer $TOKEN" "$BASE/v1/certs"

# Metadata
curl -sS -H "Authorization: Bearer $TOKEN" "$BASE/v1/certs/$ALIAS"

# Pull material
curl -sS -H "Authorization: Bearer $TOKEN" "$BASE/v1/certs/$ALIAS/export"
```

### Export JSON fields

| Field | When present |
|---|---|
| `certificate` | Leaf PEM |
| `issuer` | Issuer / intermediate PEM |
| `fullchain` | Leaf + issuer |
| `fullchain_yaml` | Same fullchain as Ansible `\|` block (2-space indent); no private key |
| `private_key_age` | Generate-key (age-sealed) |
| `private_key` | Legacy plaintext only (pre-age certs) |
| `csr` | CSR-in orders |
| `id`, `alias`, `domains`, `has_key`, `key_sealed`, `issued_at`, `expires_at` | Always |

Exports are audit-logged (`cert.export`).

## Reissue

**Auto-reissue (worker):** when remaining lifetime is inside the renew window (Admin → Renewal; default 14 days), the worker issues again. Generate-key: new key + same age recipients. CSR-in: same CSR. `alias` preserved. No API call from the client.

### Manual reissue: `POST /v1/certs/{id-or-alias}/reissue`

Prefer this over delete + `POST /v1/certs`. It keeps the short **`alias`**, removes the previous local record, and uses the same CA as the existing cert. Token must be allowed for the cert (same rules as get/export).

`Content-Type: application/json`. Body may be empty / `{}`, or:

| Field | Type | Meaning |
|---|---|---|
| `csr` | string | Optional. New CSR PEM. Replaces the stored CSR and issues with it. Names must match the existing cert’s domain set exactly. |
| `revoke_old` | bool | Optional. Revoke previous leaf at the CA after success. **Admin `api_token` only**; scoped tokens get `403`. Default `false`. |

Without `csr`:

- CSR-in: reuses the stored CSR (same keypair).
- Generate-key: mints a new key sealed to the cert’s stored age recipients.

With `csr`: old CSR (if any) is replaced; response includes `"csr_rotated": true`. Alias unchanged. Useful when rotating the private key: generate a new key + CSR with the same SANs, then reissue.

```bash
# Reuse stored CSR / generate-key
curl -sS -X POST "$BASE/v1/certs/$ALIAS/reissue" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{}'

# Replace CSR (same domains), keep alias
jq -Rs '{csr: .}' /path/to/new.csr | curl -sS -X POST "$BASE/v1/certs/$ALIAS/reissue" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  --data-binary @-
```

Success: `201` with the usual cert fields plus `replaced_id`, `csr_rotated`, `revoke_old`. Prefer the returned `alias` (same as before) and `id` (new timestamped id).

**New issue still 409s** on an active exact name set (`POST /v1/certs`). Use reissue to rotate in place. Overlapping SANs on a *different* domain set remain allowed for new issues.

## Status codes (typical)

| Code | Meaning |
|---|---|
| `200` | List / get / export / healthz |
| `201` | Issue or reissue created |
| `400` | Bad JSON, bad CSR, age recipients missing, domain/CSR mismatch |
| `401` | Missing or wrong Bearer |
| `403` | Domains / cert not allowed for this token; or `revoke_old` without admin |
| `404` | Unknown id/alias |
| `409` | Active cert already exists for that exact name set (`POST /v1/certs` only) |
| `422` | The `_acme-challenge` CNAME is missing or wrong; the message says which record to add |
| `502` | Upstream ACME / DNS failure (message in body) |

Error body shape: `{"error":"…"}`.

## Quick reference: other bots

1. Create a token at `/ui/admin/tokens` and assign the Certificate access allowlists that cover the names (or use config `api_token` for full admin).
2. Choose CSR-in (stable key in vault) or generate-key + your `age1…`. Multi-SAN: list all names / put all SANs in the CSR.
3. Set `"issuer":"aws"` or `"letsencrypt"` as required.
4. Store `alias` from the `201` response.
5. Pull with `GET …/export`; for generate-key decrypt `private_key_age` locally.
6. Rely on auto-reissue for renewals; after generate-key renew, export and decrypt again.
7. To rotate a CSR-in keypair: `POST …/reissue` with a new CSR (same names); `alias` stays put.

Revoke and local delete stay in the web UI (except optional `revoke_old` on admin reissue).
