# Certificate storage at rest (age)

Implemented. Generate-key orders write `key.pem.age` (armored); the bot never
writes plaintext `key.pem`. Recipients come from `store.key_recipients` and/or
on-demand `age_recipients` on the Issue UI / `POST /v1/certs`.
Full HTTP API (issue, export, built-in vs custom age): [api.md](api.md).

## Principle

**Leaf private keys are age-encrypted, and `acme-bot` cannot decrypt them.**

age is asymmetric, so the bot needs only the *public* recipient to write a sealed
key. The private half stays with ops/CI, off the bot host. If the bot could
decrypt unattended, its identity would sit on the same disk as the ciphertext,
so an attacker who compromised the host could decrypt every `key.pem.age`.

This works because **lego does not need the old private key to renew** - each
generate-key issuance creates a **fresh** key, so the bot never reads back what
it wrote. Clients must decrypt each new `key.pem.age` with their age identity.

**CSR-in is different:** the client keeps the private key; the bot stores only
the CSR (public) + certs. Auto-reissue reuses that CSR, so the keypair does not
change: refresh fullchain on the consumer (nginx, appliance, …), not the key.

| Path | Who holds the key | Auto-reissue |
|---|---|---|
| CSR-in (preferred) | Client only | Same key (reuse CSR) |
| Generate-key | Client after decrypting `key.pem.age` | New key every time |

Operator-facing write-up (UI): `/ui/help/generate-key`.

## Layout

```
/var/lib/acme-bot/
  certs/<id>/
    meta.json        # plaintext: id, domains, issued_at, expires_at
    cert.pem         # plaintext: public
    fullchain.pem    # plaintext: public
    issuer.pem       # plaintext: public
    key.pem.age      # armored age; recipients = ops/CI only
  account/
    account.key      # 0400, NOT age - see below
```

`meta.json` stays readable so `GET /v1/certs` and the renew worker work without
any key material. No `key.pem` is ever written, not even briefly.

## Config and on-demand recipients

```yaml
store:
  # Defaults for generate-key. The bot holds no matching identity.
  key_recipients:
    - age1...
```

Override per issue:

- UI: **Age recipients** textarea (prefilled from config)
- API: `"age_recipients": ["age1…"]` on `POST /v1/certs` (generate-key only)

Other bots may call the API either way: **CSR-in** (they keep the TLS key; no
age) or **generate-key** with their own `age1…` public key(s) in
`age_recipients`, then decrypt `private_key_age` locally. They never send a
private age identity to acme-bot. See [api.md](api.md) and UI `/ui/help/generate-key`.

If the request lists any recipients, those are used; otherwise config defaults.
At least one is required for generate-key. Any number of recipients; each can
decrypt independently.

## Store changes

`internal/store` gains a write-only sealer. Armor output so the blob is text and
drops straight into JSON.

```go
// Sealer encrypts to age recipients. It intentionally holds no identity:
// this process cannot read back what it writes.
type Sealer struct {
	recipients []age.Recipient
}

func NewSealer(lines []string) (*Sealer, error) {
	if len(lines) == 0 {
		return nil, fmt.Errorf("store.key_recipients is required")
	}
	rs := make([]age.Recipient, 0, len(lines))
	for _, l := range lines {
		r, err := age.ParseX25519Recipient(l)
		if err != nil {
			return nil, fmt.Errorf("recipient %q: %w", l, err)
		}
		rs = append(rs, r)
	}
	return &Sealer{recipients: rs}, nil
}

func (s *Sealer) Seal(plain []byte) ([]byte, error) {
	var buf bytes.Buffer
	a := armor.NewWriter(&buf)
	w, err := age.Encrypt(a, s.recipients...)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(plain); err != nil {
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	if err := a.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
```

Imports: `filippo.io/age`, `filippo.io/age/armor`.

In `Store.Save`: drop `key.pem` from the write map, seal `keyPEM`, write
`key.pem.age` at `0600` via temp file + `rename` in the same directory so a crash
cannot leave a truncated key.

## Export

`GET /v1/certs/{id}/export` returns `private_key_age` (armored blob, passed
through untouched) instead of `private_key`. Operator decrypts locally:

```bash
curl -s -H "Authorization: Bearer $TOKEN" \
  https://acme.example.com/v1/certs/$ID/export | jq -r .private_key_age \
  | age -d -i ~/.config/age/age.key > foo.key.pem
```

A stolen API token, leaked backup, or copied disk then yields a public cert and
an opaque blob.

Log every export (`id`, caller, timestamp) regardless - that record is what tells
you which keys to rotate after an incident.

## The account key is the exception

`account/account.key` is the one secret the bot must read unattended at startup,
so age cannot protect it: encrypting it to an identity that also lives on the
host is theatre. Deliver it as a credential instead.

| Platform | Handling |
|---|---|
| systemd >= 250 (EL9) | `systemd-creds encrypt` (TPM-bound) + `LoadCredential=`; never a readable file |
| Older EL | `0400 acme-bot:acme-bot` under `ReadOnlyPaths=`, delivered by Ansible vault (same pattern as `/opt/acme/acme.key`) |

Blast radius differs: this key lets an attacker revoke our certs, but not issue
new ones without also controlling `acme.example.com`. A leaked *leaf* key is
immediately usable to impersonate a service.

## Ops

**Backup** is now trivial - copy `/var/lib/acme-bot` anywhere, including less
trusted storage. Keys are already sealed. An encrypted volume is still cheap
defence in depth, but no longer load-bearing.

**Rekey** needs plaintext, so it is an operator job on a trusted machine:

```bash
age -d -i ~/.config/age/age.key key.pem.age \
  | age -a -r age1<new> -r age1<old> > key.pem.age.new
```

For 90-day certs, prefer adding the new recipient to `key_recipients` and letting
the next renewal produce a correctly-addressed file. Old blobs age out.

## Limits

Root on the bot host still sees each key in memory at issue time and can add its
own recipient going forward. This protects backups, disk images, stray copies,
and the export path - **not** a live host compromise.

Pair it with API lockdown (internal-only listener, then mTLS) and keep
`api_token` in vault. Export remains the widest door.
