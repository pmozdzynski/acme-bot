# Generate-key (no CSR)

Use this only when you **cannot** paste a CSR. Prefer [CSR-in](/ui/help/csr-aws): you keep the private key and auto-reissue reuses the same keypair.

Other automation (CI, another bot) can use **either** path over `POST /v1/certs` with a bearer token. See [API from other bots](#api-from-other-bots) below, or the full [HTTP API](/ui/help/api) / repo `docs/api.md`.

## What the bot does

1. Creates a new EC key for the domains you enter.
2. Issues the certificate at the selected CA.
3. Stores the private key as **`key.pem.age`** (age-encrypted) to the recipients in `store.key_recipients` (config), or to custom `age1…` recipients from the UI / API request.
4. **Never** stores plaintext `key.pem`. The bot has only the age *public* recipients; it **cannot decrypt** the key it wrote.

## Every renewal needs a new decrypt

Auto-reissue for generate-key certs calls issue again with a **fresh** key. The old `key.pem.age` is not reused.

After each renew you must:

1. Export the cert (`key.pem.age` + fullchain) from the UI/API.
2. Decrypt the key offline with your age identity, for example:
   ```bash
   age -d -i ~/.config/age/age.key key.pem.age > leaf.key
   ```
3. Install the new fullchain + key on the consumer (nginx, app, …).

If you skip that step, the service keeps serving the previous key while the bot’s store already has a different one.

## Why the bot does not hold a private age key

In theory the bot could decrypt and push keys to hosts if it also had an age **identity** (private key). That is intentionally **not** the default design:

- The ciphertext and the age private key would live on the same host, so an attacker who compromised that host could decrypt every `key.pem.age`.
- Configured `store.key_recipients` are ops/CI public keys; identities stay offline or in CI secrets.

If you ever needed the bot to decrypt unattended, you would need a **separate** age keypair (not the human ops default), store only that public key in `key_recipients` for those certs, and mount the matching private identity on the bot with strict access control. That is a different product choice; do not mix it with the default ops recipient. Prefer CSR-in instead.

## API from other bots

`POST /v1/certs` (Bearer token) supports both models. Callers only ever send **age public** keys (`age1…`), never a private age identity, to acme-bot.

### A) CSR-in (preferred when the caller keeps the key)

```bash
curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"issuer":"aws","csr":"-----BEGIN CERTIFICATE REQUEST-----\n…\n-----END CERTIFICATE REQUEST-----\n"}' \
  https://acme.example.com/v1/certs
```

- Domains come from the CSR; `age_recipients` is ignored.
- Export returns fullchain (and CSR); **no** private key.
- Auto-reissue reuses the stored CSR → same keypair on the caller side.
- Omit `issuer` to use the server default (**aws** / Amazon); set `"letsencrypt"` only when you need LE.

### B) Generate-key with the caller’s age public key

```bash
curl -sS -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"issuer":"aws","domains":["app.example.com"],"age_recipients":["age1…"]}' \
  https://acme.example.com/v1/certs
```

- If `age_recipients` is omitted, the configured `store.key_recipients` is used.
- Export includes `private_key_age`; the other bot decrypts with **its** age private key.
- Each auto-reissue mints a new key sealed to the same recipients recorded on the cert. Pull/export and decrypt again.

So another bot can choose: hold the TLS key itself (CSR-in), or receive an age-sealed key sealed to a public key it provided (generate-key). acme-bot still does not need (and should not hold) a private age key for either path.

## When generate-key is still useful

- One-off lab / bootstrap before you have a CSR workflow.
- Another bot or CI that already decrypts `*.age` and deploys PEMs: pass that bot’s `age1…` in `age_recipients`.

For long-lived TLS fronts (e.g. nginx for `acme.example.com`), use **CSR-in** and keep the private key in Ansible vault (or your secret store). Auto-reissue then only refreshes the fullchain.
