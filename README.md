# ⚡ LECD — Lightning Encrypted Content Delivery

A production-ready pay-to-decrypt infrastructure layer: content is stored
encrypted, a Lightning invoice is issued per request, and the decryption key
is released only after the invoice is settled.

```
┌─────────────┐  upload    ┌──────────┐  encrypt  ┌──────────────┐
│   Creator   │──────────▶│  LECD    │──────────▶│  Encrypted   │
└─────────────┘           │  Server  │           │  File Store  │
                          └──────────┘           └──────────────┘
                               │ ▲
          invoice/key          │ │ payment confirmed
                               ▼ │
┌─────────────┐  pay      ┌──────────┐  settle   ┌──────────────┐
│   Consumer  │──────────▶│   LND    │──────────▶│  Lightning   │
│             │◀──────────│  Node    │           │  Network     │
│ (key+decrypt│  key      └──────────┘           └──────────────┘
└─────────────┘
```

---

## Architecture

```
lecd/
├── main.py            FastAPI app entry point + startup lifecycle
├── config.py          Settings (env vars with sane defaults)
├── database.py        SQLAlchemy ORM models (content, keys, invoices, logs)
├── crypto.py          ChaCha20-Poly1305 / AES-GCM + HKDF key management
├── key_manager.py     Key wrap/unwrap with master KEK (keys never stored raw)
├── lightning.py       LND REST API client + mock for development
├── models.py          Pydantic request/response schemas
├── routes/
│   ├── content.py     Upload, metadata, encrypted download
│   ├── invoices.py    Invoice creation + payment status polling
│   └── keys.py        Key release (gated behind payment + token verification)
├── cli.py             Click CLI for upload / invoice / status / key / demo
├── client_example.py  Full programmatic demo (upload → pay → decrypt)
└── requirements.txt
```

---

## Security Design

| Concern | Mechanism |
|---|---|
| Content encryption | ChaCha20-Poly1305 (AEAD, 256-bit key, random nonce per operation) |
| Key storage | Keys are wrapped with HKDF-derived KEK — plaintext keys never touch disk |
| Key derivation | HKDF-SHA256 with per-record random salt + info binding |
| Access control | HMAC-SHA256 signed access tokens with expiry |
| Replay prevention | `key_retrieved` flag on invoice — one payment = one key retrieval |
| Audit trail | Immutable `access_logs` table — every key request is recorded |
| AAD binding | Ciphertext bound to `content_id` — swapping ciphertext is detected |
| Chunked integrity | Each chunk bound to `{content_id}:chunk:{index}` — chunks cannot be reordered |

---

## Prerequisites

- Python 3.11+
- A running LND node (or use `LND_USE_MOCK=true` for development)

---

## Quick Start (Development with Mock LND)

```bash
# 1. Clone and install
git clone <repo>
cd lecd
pip install -r requirements.txt

# 2. Start the server with mock Lightning (auto-settles invoices after 5s)
LND_USE_MOCK=true python main.py

# 3. Run the full end-to-end demo
python client_example.py

# 4. Or use the CLI
LND_USE_MOCK=true python cli.py demo ./README.md "Test Article" --price 100
```

Open **http://127.0.0.1:8000/docs** for the interactive Swagger UI.

---

## Quick Start (Production with LND)

```bash
# Set required environment variables
export LND_REST_URL="https://your-lnd-node:8080"
export LND_MACAROON_HEX="$(xxd -p ~/.lnd/data/chain/bitcoin/mainnet/admin.macaroon | tr -d '\n')"
export LND_TLS_CERT_PATH="$HOME/.lnd/tls.cert"
export MASTER_SECRET="$(openssl rand -hex 32)"   # Store securely — losing this = losing all keys
export TOKEN_SECRET="$(openssl rand -hex 32)"

# Run
python main.py
```

---

## CLI Usage

```bash
# Upload a file
python cli.py --api-url http://localhost:8000 upload ./article.pdf "My Article" --price 1000

# Request an invoice
python cli.py invoice <content_id> --session my-user-123

# Pay the invoice in your Lightning wallet, then check status
python cli.py status <content_id> --session my-user-123 --wait

# Retrieve the decryption key
python cli.py key <content_id> --token <access_token_from_status>

# Download the encrypted file
python cli.py download <content_id> --output ./article.enc.json

# Decrypt locally
python cli.py decrypt ./article.enc.json --key-hex <key_hex> --content-id <id> --output ./article.pdf

# Full automated demo (requires mock LND)
python cli.py demo ./myfile.txt "Demo" --price 100
```

---

## API Reference

### POST `/content/upload`
Upload a file. Accepts `multipart/form-data`.

**Fields:** `file`, `title`, `price_sats`, `algorithm`, `description`, `chunk_size`

**Returns:** `content_id`, fingerprint, chunk count

---

### GET `/content/{id}`
Public metadata: title, price, size, algorithm. No authentication required.

---

### GET `/content/{id}/download`
Returns the encrypted ciphertext as JSON. Useless without the key.

---

### POST `/content/{id}/invoice`
Create a Lightning invoice for this content.

**Body:** `{ "session_id": "..." }`

**Returns:** `payment_request` (BOLT-11), `payment_hash`, `invoice_id`

---

### GET `/content/{id}/status?session_id=...`
Poll for payment settlement.

**Returns:** `is_paid`, `is_expired`, `access_token` (once paid)

---

### GET `/content/{id}/key?access_token=...`
**The gated endpoint.** Releases the decryption key.

- Token must be valid and unexpired
- Invoice must be paid and not expired
- Key can only be retrieved once per invoice (configurable with `ALLOW_KEY_REUSE=true`)

**Returns:** `key_hex` (32 bytes / 64 hex chars)

---

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `LND_USE_MOCK` | `false` | Use in-memory mock LND (auto-settles) |
| `LND_REST_URL` | `https://127.0.0.1:8080` | LND REST endpoint |
| `LND_MACAROON_HEX` | _(empty)_ | Admin macaroon as hex string |
| `LND_TLS_CERT_PATH` | `~/.lnd/tls.cert` | Path to LND TLS certificate |
| `LND_VERIFY_TLS` | `true` | Verify TLS cert (set false for dev) |
| `MASTER_SECRET` | _(random)_ | 32-byte hex master key. **Must be set persistently in production** |
| `TOKEN_SECRET` | _(random)_ | HMAC key for access tokens |
| `TOKEN_TTL_SECONDS` | `3600` | Access token validity window |
| `INVOICE_EXPIRY_SECONDS` | `3600` | Lightning invoice expiry |
| `DATABASE_URL` | `sqlite:///./lecd.db` | SQLAlchemy database URL |
| `CONTENT_STORAGE_PATH` | `./content_store` | Directory for encrypted files |
| `MAX_UPLOAD_BYTES` | `104857600` | Max upload size (100 MB) |
| `CHUNK_SIZE_BYTES` | `524288` | Chunk size for large files (512 KB) |
| `ALLOW_KEY_REUSE` | `false` | Allow multiple key retrievals per invoice |
| `DEBUG` | `false` | Enable debug logging + auto-reload |

---

## Database Schema

```sql
content        (id, title, description, content_type, price_sats,
                encrypted_file_path, plaintext_size_bytes, chunk_count,
                algorithm, is_active, created_at)

content_keys   (content_id, encrypted_key_b64, hkdf_salt_hex,
                key_nonce_hex, created_at)

invoices       (id, content_id, session_id, payment_request, payment_hash,
                amount_sats, is_paid, is_expired, settled_at, key_retrieved,
                created_at, expires_at)

access_logs    (id, content_id, invoice_id, session_id, outcome,
                client_ip, timestamp)
```

---

## Key Flow Diagram

```
UPLOAD
──────
plaintext → encrypt(key) → ciphertext (stored on disk)
            wrap(key, KEK) → encrypted_key (stored in DB)
            [key discarded from memory]

PURCHASE
────────
client  →  POST /invoice       →  BOLT-11 payment_request
client  →  [pays Lightning]
client  →  GET  /status        →  is_paid=true, access_token
client  →  GET  /key?token=... →  key_hex
client  →  GET  /download      →  ciphertext
client  →  decrypt(ciphertext, key_hex)  →  plaintext

KEY RELEASE GUARDS
──────────────────
1. Token signature valid (HMAC-SHA256)?
2. Token not expired?
3. Token content_id == requested content_id?
4. Invoice exists and is_paid?
5. Invoice not expired or cancelled?
6. key_retrieved == false (replay protection)?
7. session_id in token == session_id on invoice?
→ All 7 checks pass: unwrap key and return key_hex
```

---

## Production Hardening Checklist

- [ ] Set `MASTER_SECRET` from a secrets manager or HSM — losing this = losing all keys
- [ ] Set `TOKEN_SECRET` from a secrets manager
- [ ] Use PostgreSQL (`DATABASE_URL=postgresql://...`)
- [ ] Put LECD behind a TLS-terminating reverse proxy (nginx/Caddy)
- [ ] Restrict CORS origins in `main.py`
- [ ] Use a read-only LND invoice macaroon instead of admin
- [ ] Set `LND_VERIFY_TLS=true` with a CA-signed cert
- [ ] Add rate limiting (e.g., slowapi) on `/invoice` and `/key`
- [ ] Run as a non-root user in a container
- [ ] Mount `content_store` on encrypted storage
- [ ] Back up `lecd.db` — without it, sold content cannot be re-downloaded

---

## Bonus Feature: Chunked Streaming

Large files are automatically split into encrypted chunks. Each chunk has its
own nonce and is bound to `{content_id}:chunk:{index}` as AAD, preventing
chunk reordering or substitution attacks.

To enable pay-per-chunk streaming, derive per-chunk invoices by passing
`chunk_size=<bytes>` on upload and generating separate invoices per chunk index.

---

## License

MIT — build on top of this freely.
