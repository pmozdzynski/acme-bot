# acme-bot

Self-hosted certificate manager. Target is a single Dockerized service that issues
publicly trusted certificates from **Let's Encrypt** (DNS-01 via BIND RFC2136/TSIG) and
**AWS ACM ACME** (pre-authorized domain validation), behind one HTTP API used by operators
and internal automation.

Full design, including diagrams: [docs/architectures.md](docs/architectures.md).
HTTP API reference (issue, export, AWS vs LE, age keys): [docs/api.md](docs/api.md) (UI: `/ui/help/api`).

## Status

What is in the tree today (treat `docs/architectures.md` as the longer-term target):

| Area | State |
|---|---|
| Let's Encrypt DNS-01 via RFC2136/TSIG | Working (`internal/acme`) |
| AWS ACM ACME issuer | Designed only, not implemented |
| DNS pre-checks (`internal/dnsutil`) | Wired into issue path (`ensureChallengeCNAMEs`) |
| Web UI | Working (`internal/ui`): login, certs, issue, export (PEM, ZIP); admin Users, Certificate access, API tokens, Events, Renewal, Directory |
| API auth | YAML `api_token` = admin; zone-scoped tokens from Admin → API tokens (`authstore`). YAML `clients` / `internal/auth` still **not** used for HTTP auth |
| Certificate access (allowlists) | Domains, local users, AD groups, DNS check resolvers, notify emails (`authstore`) |
| Notify emails | Stored/resolved (default: config `email`); shown in UI - **delivery not implemented yet** |
| Auto-reissue | Worker (`internal/renew`); default window **14 days**; Admin → Renewal; per-cert skip |
| Aliases | Short opaque codes on certs; survive auto-reissue; usable in `/v1/certs/<id-or-alias>` |
| Orders API (`POST /v1/orders`, `pending_dns`) | Designed only; server still serves blocking `POST /v1/certs` |
| Key custody | CSR-in works; generate-key stores `key.pem.age` (`store.key_recipients` and/or request `age_recipients`) |
| Audit | Working (`internal/audit`) |
| Docker image / CI | Dockerfile present (Podman smoke); CI not present |

## Layout

| Path | Purpose |
|---|---|
| `cmd/acme-bot` | HTTP API + UI process; starts renew worker |
| `internal/acme` | lego client, Let's Encrypt DNS-01, CNAME pre-checks |
| `internal/api` | HTTP `/v1` handlers |
| `internal/ui` | Operator UI (login, certs, admin) |
| `internal/authstore` | Users, allowlists, API tokens, renew settings, LDAP |
| `internal/auth` | Named YAML clients (built/tested; **not** wired into HTTP auth) |
| `internal/renew` | Auto-reissue worker |
| `internal/audit` | Audit log |
| `internal/config` | Config loading, defaults, validation |
| `internal/dnsutil` | Public DNS lookups, `_acme-challenge` CNAME derivation |
| `internal/store` | Cert/key storage under `data_dir` (aliases, age keys) |
| `configs/config.example.yaml` | Config template |
| `configs/config.local.example.yaml` | Local Podman smoke config template |
| `docs/architectures.md` | Dual-issuer design and diagrams |
| `docs/api.md` | HTTP `/v1` API (issue, reissue, export, AWS vs LE, age) |
| `internal/ui/docs/api.md` | Same API help embedded in UI (`/ui/help/api`) |
| `internal/ui/docs/csr-san-issuers.md` | CSR shape LE vs AWS (embedded; UI `/ui/help/csr-aws`) |
| `internal/ui/docs/issue-aws.md` | AWS issue steps: ACM validation → DNS → bot (UI `/ui/help/issue-aws`) |
| `internal/ui/docs/issue-le.md` | Let's Encrypt DNS-01 steps (UI `/ui/help/issue-le`) |
| `docs/cert-storage-age.md` | Age-encrypted keys at rest |
| `docs/logo/` | ACME icon |
| `deploy/bind/` | Zone and `named.conf` snippets |

All hostnames, addresses and keys in this repo are examples (`example.com`, RFC 5737 ranges).
Replace them with your own; `dns.zone_acme`, `dns.zone_parent` and `dns.nameservers` have no
defaults and must be set.

## One-time DNS (masters)

1. Create the key: `./deploy/gen-acme-key.sh /opt/acme/acme.key`
2. Install the same file on **ns1**, **ns2** (if master), and the **bot** host, mode `0640`,
   readable by `named` and `acme-bot`
3. Deploy `deploy/bind/acme.example.com.zone` plus the `named.conf` include
4. In `example.com`: CAA for `letsencrypt.org` (and Amazon if AWS is used), and `acme NS ns1/ns2`
5. Per hostname, add the challenge alias: `_acme-challenge.foo CNAME foo.acme.example.com.`

Prefer **ns2 as slave** of `acme.example.com` from ns1 (see snippet), **or** keep both
masters and list both under `dns.nameservers` so the bot dual-updates via TSIG.

The bot only writes short-lived TXT inside `acme.example.com`. Everything in `example.com`,
including AWS validation CNAMEs, is published by whoever manages that zone.

## Build and run

```bash
go build -o /usr/local/bin/acme-bot ./cmd/acme-bot

cp configs/config.example.yaml /etc/acme-bot/config.yaml
# set email, dns.zone_acme/zone_parent/nameservers, api_token (or UI bootstrap admin), store.key_recipients;
# keep letsencrypt.staging: true until proven
/usr/local/bin/acme-bot -config /etc/acme-bot/config.yaml
```

First admin login: set `ui.bootstrap_admin_user` / `ui.bootstrap_admin_password` in config, or
`ACME_BOT_BOOTSTRAP_ADMIN_USER` / `ACME_BOT_BOOTSTRAP_ADMIN_PASSWORD`. Then use Admin → API tokens
for machine tokens (YAML `clients` are not used for `/v1` auth today).

Local user creation (Admin → Users) is **hidden by default**. Enable with
`-allow-local-user-create` or `ui.allow_local_user_create: true`.

Checks before pushing:

```bash
gofmt -l .
go vet ./...
go test ./...
```

## Web UI

Root `/` redirects to `/login` (local users and optional AD). Operators issue and export certs;
admins also manage:

| Page | Purpose |
|---|---|
| Users | Local/AD accounts and roles (create local users only if enabled at start) |
| Events | Admin audit table (issue / reissue / revoke / delete; optional all events) from `audit.jsonl` |
| Certificate access | Allowlists: domains, users/AD groups, DNS check resolvers, **notification emails** |
| API tokens | Zone-scoped bearer tokens for `/v1` |
| Renewal | Global auto-reissue on/off and renew window (default 14 days) |
| Directory | LDAP directory settings / browse |

**Notify emails:** Admin → Certificate access → per-allowlist list. Empty → the config `email`.
Matching allowlists are unioned and shown on certs list/detail. Contacts are stored for later
notifications; the bot does **not** send mail yet. Issue/API does not snapshot emails onto the cert.

**Auto-reissue:** background worker (`renew.interval`, default `1h`). When remaining lifetime is at
or below the window (`renew.letsencrypt_before` or Admin → Renewal; product default **14d** / 336h),
the bot issues a new cert (generate-key or stored CSR), keeps the short **alias**, and removes the
old local copy (does not revoke at Let's Encrypt). Per-cert skip is on the cert detail page.

## Local Podman (smoke test)

Bring the API up on your Mac without real BIND or Let's Encrypt. Cert issuance will fail until you point at your own BIND masters with a real TSIG key.

Prerequisites: [Podman](https://podman.io/) installed; on macOS start the VM if needed:

```bash
podman machine start
```

Prepare gitignored local files from the examples:

```bash
cp configs/config.local.example.yaml configs/config.local.yaml
cp deploy/bind/acme.key.local.example deploy/bind/acme.key.local
```

Build and run:

```bash
podman build -t acme-bot:local .
podman run --rm -p 8443:8443 \
  -v ./configs/config.local.yaml:/etc/acme-bot/config.yaml:ro \
  -v ./deploy/bind/acme.key.local:/opt/acme/acme.key:ro \
  -v acme-bot-data:/var/lib/acme-bot \
  acme-bot:local
```

Smoke checks (default token from the example config):

```bash
export TOKEN=local-dev-token-change-me
curl -s http://127.0.0.1:8443/healthz
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8443/v1/certs
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8443/v1/certs
```

Expect `/healthz` with `"ok":true`, unauthorized list as `401`, and an authenticated list as an empty JSON array (or existing certs from the volume).

## API (current)

Full reference: **[docs/api.md](docs/api.md)** (also `/ui/help/api` after deploy).

Auth: `Authorization: Bearer …`. YAML `api_token` is admin; Admin → API tokens are
allowlist-scoped. Prefer response `alias` over timestamped `id`. Revoke/delete remain UI-only.

```bash
# See docs/api.md for CSR-in, AWS vs LE, age recipients, reissue, and status codes.
curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"issuer":"aws","domains":["foo.example.com"],"age_recipients":["age1…"]}' \
  https://acme.example.com/v1/certs
curl -s -H "Authorization: Bearer $TOKEN" https://acme.example.com/v1/certs/<alias>/export
```

CSR shape (LE vs AWS): [internal/ui/docs/csr-san-issuers.md](internal/ui/docs/csr-san-issuers.md)
(UI `/ui/help/csr-aws`). Wildcard example:
`{"domains":["*.apps.k8s.example.com","apps.k8s.example.com"]}`.

## Known gaps

- `letsencrypt.staging` defaults to `false` (production) when the key is omitted. Always set it
  explicitly until the BIND path is proven.
- YAML `clients` / `internal/auth` are validated and unit-tested but **not** used for `/v1` auth;
  use `api_token` (admin) and Admin → API tokens (zone-scoped). Legacy `api_token` still expands
  into a `*` client in config for compatibility only.
- Notify emails are stored and shown; outbound notification delivery is not implemented yet.
- `internal/dnsutil` derives challenge targets as `foo.bar.acme.example.com`, while
  `deploy/bind/example.com.delegation.snippet` shows hyphen-flattened `foo-bar.acme.example.com`.
  Prefer the dotted convention; align parent-zone CNAMEs with what the pre-check expects.
