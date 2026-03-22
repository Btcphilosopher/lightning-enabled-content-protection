"""
LECD — cli.py
Command-line interface for content management, testing, and administration.

Usage
-----
    python cli.py --help
    python cli.py upload  ./myfile.pdf "My Article" --price 1000
    python cli.py invoice <content_id> --session my-session-1
    python cli.py status  <content_id> --session my-session-1
    python cli.py key     <content_id> --token <access_token>
    python cli.py decrypt <content_id> --key-hex <hex> --output ./decrypted.pdf
    python cli.py demo    ./myfile.txt "Demo Article" --price 100
"""

import base64
import json
import sys
import time
from pathlib import Path
from typing import Optional

import click
import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

# ── Config ────────────────────────────────────────────────────────────────────

DEFAULT_API = "http://127.0.0.1:8000"


def _api(base_url: str) -> str:
    return base_url.rstrip("/")


def _client(base_url: str) -> httpx.Client:
    return httpx.Client(base_url=_api(base_url), timeout=30)


# ── CLI root ──────────────────────────────────────────────────────────────────

@click.group()
@click.option("--api-url", default=DEFAULT_API, envvar="LECD_API_URL",
              show_default=True, help="LECD API base URL")
@click.pass_context
def cli(ctx, api_url):
    """LECD — Lightning Encrypted Content Delivery CLI"""
    ctx.ensure_object(dict)
    ctx.obj["api_url"] = api_url


# ── Upload ─────────────────────────────────────────────────────────────────────

@cli.command()
@click.argument("file_path", type=click.Path(exists=True))
@click.argument("title")
@click.option("--price", "price_sats", required=True, type=int,
              help="Price in satoshis")
@click.option("--description", default=None, help="Content description")
@click.option("--algorithm", default="chacha20_poly1305",
              type=click.Choice(["chacha20_poly1305", "aes_gcm"]),
              help="Encryption algorithm")
@click.option("--chunk-size", default=0, type=int,
              help="Chunk size in bytes (0 = default)")
@click.pass_context
def upload(ctx, file_path, title, price_sats, description, algorithm, chunk_size):
    """Encrypt and upload a file to LECD."""
    path = Path(file_path)
    click.echo(f"📦  Uploading: {path.name}  ({path.stat().st_size:,} bytes)")

    with _client(ctx.obj["api_url"]) as client:
        with open(path, "rb") as f:
            data = {
                "title":      title,
                "price_sats": str(price_sats),
                "algorithm":  algorithm,
            }
            if description:
                data["description"] = description
            if chunk_size > 0:
                data["chunk_size"] = str(chunk_size)

            resp = client.post(
                "/content/upload",
                files={"file": (path.name, f, "application/octet-stream")},
                data=data,
            )

    if resp.status_code != 201:
        click.echo(f"❌  Upload failed: {resp.status_code} — {resp.text}", err=True)
        sys.exit(1)

    result = resp.json()
    click.echo(f"✅  Uploaded successfully!")
    click.echo(f"    content_id  : {result['content_id']}")
    click.echo(f"    title       : {result['title']}")
    click.echo(f"    price       : {result['price_sats']} sats")
    click.echo(f"    chunks      : {result['chunk_count']}")
    click.echo(f"    algorithm   : {result['algorithm']}")
    click.echo(f"    fingerprint : {result['fingerprint']}")


# ── Create invoice ─────────────────────────────────────────────────────────────

@cli.command()
@click.argument("content_id")
@click.option("--session", "session_id", required=True, help="Your session/user ID")
@click.pass_context
def invoice(ctx, content_id, session_id):
    """Request a Lightning invoice for content access."""
    with _client(ctx.obj["api_url"]) as client:
        resp = client.post(
            f"/content/{content_id}/invoice",
            json={"session_id": session_id},
        )

    if resp.status_code not in (200, 201):
        click.echo(f"❌  Invoice error: {resp.status_code} — {resp.text}", err=True)
        sys.exit(1)

    inv = resp.json()
    click.echo(f"⚡  Lightning Invoice Created")
    click.echo(f"    invoice_id    : {inv['invoice_id']}")
    click.echo(f"    amount        : {inv['amount_sats']} sats")
    click.echo(f"    expires_at    : {inv['expires_at']}")
    click.echo(f"    payment_hash  : {inv['payment_hash'][:32]}...")
    click.echo(f"\n    BOLT-11:\n    {inv['payment_request']}\n")
    click.echo("    Pay this invoice, then run:  lecd status <content_id> --session <id>")


# ── Payment status ─────────────────────────────────────────────────────────────

@cli.command()
@click.argument("content_id")
@click.option("--session", "session_id", required=True, help="Your session/user ID")
@click.option("--wait", is_flag=True, help="Keep polling until paid or expired")
@click.option("--interval", default=3, type=int, help="Poll interval in seconds")
@click.pass_context
def status(ctx, content_id, session_id, wait, interval):
    """Check payment status for a content + session."""
    api_url = ctx.obj["api_url"]

    def _poll():
        with _client(api_url) as client:
            resp = client.get(
                f"/content/{content_id}/status",
                params={"session_id": session_id},
            )
        if resp.status_code != 200:
            click.echo(f"❌  Status error: {resp.status_code} — {resp.text}", err=True)
            return None
        return resp.json()

    while True:
        st = _poll()
        if st is None:
            sys.exit(1)

        if st["is_paid"]:
            click.echo(f"✅  Payment confirmed!")
            click.echo(f"    invoice_id   : {st['invoice_id']}")
            click.echo(f"    settled_at   : {st['settled_at']}")
            click.echo(f"    access_token : {st['access_token'][:40]}...")
            click.echo(f"\n    Run:  lecd key {content_id} --token <access_token>")
            click.echo(f"    Token: {st['access_token']}")
            return
        elif st["is_expired"]:
            click.echo(f"⏱️   Invoice expired. Request a new one.")
            return
        else:
            click.echo(f"⏳  Not yet paid (hash={st['payment_hash'][:16]}...)")
            if not wait:
                return
            time.sleep(interval)


# ── Retrieve key ───────────────────────────────────────────────────────────────

@cli.command()
@click.argument("content_id")
@click.option("--token", "access_token", required=True, help="Access token from /status")
@click.pass_context
def key(ctx, content_id, access_token):
    """Retrieve the decryption key for paid content."""
    with _client(ctx.obj["api_url"]) as client:
        resp = client.get(
            f"/content/{content_id}/key",
            params={"access_token": access_token},
        )

    if resp.status_code != 200:
        click.echo(f"❌  Key retrieval failed: {resp.status_code} — {resp.text}", err=True)
        sys.exit(1)

    result = resp.json()
    click.echo(f"🔑  Decryption Key Retrieved")
    click.echo(f"    content_id : {result['content_id']}")
    click.echo(f"    algorithm  : {result['algorithm']}")
    click.echo(f"    key (hex)  : {result['key_hex']}")
    click.echo(f"\n    ⚠️  Keep this key secret and secure.")


# ── Download encrypted content ────────────────────────────────────────────────

@cli.command()
@click.argument("content_id")
@click.option("--output", "-o", required=True, type=click.Path(), help="Output path")
@click.pass_context
def download(ctx, content_id, output):
    """Download the encrypted ciphertext to disk."""
    with _client(ctx.obj["api_url"]) as client:
        resp = client.get(f"/content/{content_id}/download")

    if resp.status_code != 200:
        click.echo(f"❌  Download failed: {resp.status_code} — {resp.text}", err=True)
        sys.exit(1)

    Path(output).write_text(resp.text, encoding="utf-8")
    click.echo(f"📥  Encrypted content saved to: {output}")


# ── Decrypt locally ───────────────────────────────────────────────────────────

@cli.command()
@click.argument("encrypted_json", type=click.Path(exists=True))
@click.option("--key-hex", required=True, help="Decryption key (hex)")
@click.option("--content-id", required=True, help="Content ID (needed for AAD)")
@click.option("--output", "-o", required=True, type=click.Path(), help="Output path")
def decrypt(encrypted_json, key_hex, content_id, output):
    """Decrypt a downloaded content file using a retrieved key."""
    key  = bytes.fromhex(key_hex)
    data = json.loads(Path(encrypted_json).read_text(encoding="utf-8"))

    click.echo(f"🔓  Decrypting...")

    if data["type"] == "single":
        plaintext = _decrypt_single(data["payload"], key, content_id)
    elif data["type"] == "chunked":
        click.echo(f"    Decrypting {len(data['chunks'])} chunks...")
        plaintext = _decrypt_chunked(data["chunks"], key, content_id)
    else:
        click.echo("❌  Unknown content format", err=True)
        sys.exit(1)

    Path(output).write_bytes(plaintext)
    click.echo(f"✅  Decrypted to: {output}  ({len(plaintext):,} bytes)")


def _decrypt_single(payload: dict, key: bytes, content_id: str) -> bytes:
    algorithm  = payload["algorithm"]
    ciphertext = base64.b64decode(payload["ciphertext_b64"])
    nonce      = bytes.fromhex(payload["nonce_hex"])
    aad        = bytes.fromhex(payload["aad_hex"]) if payload.get("aad_hex") else None

    if algorithm == "chacha20_poly1305":
        cipher = ChaCha20Poly1305(key)
    else:
        cipher = AESGCM(key)
    return cipher.decrypt(nonce, ciphertext, aad)


def _decrypt_chunked(chunks: list, key: bytes, content_id: str) -> bytes:
    result = b""
    for chunk in sorted(chunks, key=lambda c: c["index"]):
        nonce      = bytes.fromhex(chunk["nonce_hex"])
        ciphertext = base64.b64decode(chunk["ciphertext_b64"])
        algorithm  = chunk.get("algorithm", "chacha20_poly1305")
        aad        = f"{content_id}:chunk:{chunk['index']}".encode()

        if algorithm == "chacha20_poly1305":
            cipher = ChaCha20Poly1305(key)
        else:
            cipher = AESGCM(key)
        result += cipher.decrypt(nonce, ciphertext, aad)
    return result


# ── Full end-to-end demo ───────────────────────────────────────────────────────

@cli.command()
@click.argument("file_path", type=click.Path(exists=True))
@click.argument("title")
@click.option("--price", "price_sats", default=100, type=int, show_default=True)
@click.option("--output", "-o", default="./decrypted_demo", show_default=True)
@click.pass_context
def demo(ctx, file_path, title, price_sats, output):
    """
    Full end-to-end demo:
      upload → invoice → (auto-wait for mock payment) → key → decrypt

    Requires LND_USE_MOCK=true (the default mock auto-settles after 5s).
    """
    api_url    = ctx.obj["api_url"]
    session_id = f"demo-session-{int(time.time())}"
    path       = Path(file_path)

    click.echo(f"\n{'='*60}")
    click.echo(f"  LECD End-to-End Demo")
    click.echo(f"{'='*60}\n")

    # Step 1: Upload
    click.echo("Step 1: Uploading content...")
    with _client(api_url) as client:
        with open(path, "rb") as f:
            resp = client.post(
                "/content/upload",
                files={"file": (path.name, f, "application/octet-stream")},
                data={"title": title, "price_sats": str(price_sats), "algorithm": "chacha20_poly1305"},
            )
    if resp.status_code != 201:
        click.echo(f"❌  Upload failed: {resp.text}", err=True)
        sys.exit(1)
    up = resp.json()
    content_id = up["content_id"]
    click.echo(f"    ✅ content_id = {content_id}\n")

    # Step 2: Invoice
    click.echo("Step 2: Requesting Lightning invoice...")
    with _client(api_url) as client:
        resp = client.post(
            f"/content/{content_id}/invoice",
            json={"session_id": session_id},
        )
    inv = resp.json()
    click.echo(f"    ✅ invoice_id = {inv['invoice_id']}")
    click.echo(f"    payment_request = {inv['payment_request'][:60]}...\n")

    # Step 3: Wait for payment (mock auto-settles)
    click.echo("Step 3: Waiting for payment settlement (mock auto-settles in 5s)...")
    access_token = None
    for attempt in range(15):
        time.sleep(2)
        with _client(api_url) as client:
            resp = client.get(
                f"/content/{content_id}/status",
                params={"session_id": session_id},
            )
        st = resp.json()
        if st["is_paid"]:
            access_token = st["access_token"]
            click.echo(f"    ✅ Payment confirmed!\n")
            break
        click.echo(f"    ⏳ Attempt {attempt+1}: not yet paid...")
    else:
        click.echo("❌  Timed out waiting for payment", err=True)
        sys.exit(1)

    # Step 4: Retrieve key
    click.echo("Step 4: Retrieving decryption key...")
    with _client(api_url) as client:
        resp = client.get(
            f"/content/{content_id}/key",
            params={"access_token": access_token},
        )
    key_data = resp.json()
    key_hex  = key_data["key_hex"]
    click.echo(f"    ✅ Key retrieved: {key_hex[:32]}...\n")

    # Step 5: Download encrypted content
    click.echo("Step 5: Downloading encrypted content...")
    with _client(api_url) as client:
        resp = client.get(f"/content/{content_id}/download")
    enc_data = resp.json()

    # Step 6: Decrypt locally
    click.echo("Step 6: Decrypting locally...")
    key = bytes.fromhex(key_hex)
    if enc_data.get("chunks"):
        plaintext = _decrypt_chunked(enc_data["chunks"], key, content_id)
    else:
        payload = {
            "algorithm":      enc_data["algorithm"],
            "ciphertext_b64": enc_data["ciphertext_b64"],
            "nonce_hex":      enc_data["nonce_hex"],
            "aad_hex":        content_id.encode().hex(),
        }
        plaintext = _decrypt_single(payload, key, content_id)

    out_path = Path(output)
    out_path.write_bytes(plaintext)

    click.echo(f"\n{'='*60}")
    click.echo(f"  ✅ Demo complete!")
    click.echo(f"     Original : {path}  ({path.stat().st_size:,} bytes)")
    click.echo(f"     Decrypted: {out_path}  ({len(plaintext):,} bytes)")
    match = path.read_bytes() == plaintext
    click.echo(f"     Match    : {'✅ YES — byte-perfect' if match else '❌ NO — mismatch!'}")
    click.echo(f"{'='*60}\n")


# ── Health ────────────────────────────────────────────────────────────────────

@cli.command()
@click.pass_context
def health(ctx):
    """Check API server health."""
    with _client(ctx.obj["api_url"]) as client:
        resp = client.get("/health")
    h = resp.json()
    click.echo(f"Status  : {h['status']}")
    click.echo(f"Version : {h['version']}")
    click.echo(f"LND     : {'✅ online' if h['lnd_online'] else '❌ offline'}")
    click.echo(f"DB      : {'✅ online' if h['db_online'] else '❌ offline'}")


if __name__ == "__main__":
    cli(obj={})
