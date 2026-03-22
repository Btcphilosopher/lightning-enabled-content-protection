"""
LECD — client_example.py
Demonstrates the complete pay-to-decrypt flow in pure Python.

This script walks through all six steps:
  1.  Upload encrypted content to the LECD server
  2.  Receive a Lightning invoice
  3.  Pay the invoice (simulated via the mock client)
  4.  Poll for payment confirmation and receive an access token
  5.  Retrieve the decryption key
  6.  Download ciphertext and decrypt locally

Run
---
    # Start the server with mock LND first:
    LND_USE_MOCK=true python main.py

    # Then run this script:
    python client_example.py
"""

import base64
import io
import json
import time

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

# ── Configuration ─────────────────────────────────────────────────────────────

API_BASE   = "http://127.0.0.1:8000"
SESSION_ID = f"example-session-{int(time.time())}"


def log(step: int, msg: str):
    print(f"\n{'━'*60}")
    print(f"  Step {step}: {msg}")
    print(f"{'━'*60}")


# ── Helper: local decryption ───────────────────────────────────────────────────

def decrypt_content(enc_response: dict, key_hex: str, content_id: str) -> bytes:
    """
    Decrypt content using the retrieved key.
    Handles both single-blob and chunked responses.
    """
    key = bytes.fromhex(key_hex)

    # The /download endpoint returns structured JSON
    if enc_response.get("chunks"):
        # Chunked — decrypt each chunk and concatenate
        plaintext = b""
        for chunk in sorted(enc_response["chunks"], key=lambda c: c["index"]):
            nonce      = bytes.fromhex(chunk["nonce_hex"])
            ciphertext = base64.b64decode(chunk["ciphertext_b64"])
            algorithm  = chunk.get("algorithm", "chacha20_poly1305")
            aad        = f"{content_id}:chunk:{chunk['index']}".encode()

            cipher = ChaCha20Poly1305(key) if algorithm == "chacha20_poly1305" else AESGCM(key)
            plaintext += cipher.decrypt(nonce, ciphertext, aad)
        return plaintext
    else:
        # Single blob
        nonce      = bytes.fromhex(enc_response["nonce_hex"])
        ciphertext = base64.b64decode(enc_response["ciphertext_b64"])
        algorithm  = enc_response.get("algorithm", "chacha20_poly1305")
        aad        = content_id.encode()

        cipher = ChaCha20Poly1305(key) if algorithm == "chacha20_poly1305" else AESGCM(key)
        return cipher.decrypt(nonce, ciphertext, aad)


# ── Main flow ─────────────────────────────────────────────────────────────────

def main():
    print("\n" + "═"*60)
    print("  LECD Client — Pay-to-Decrypt Demo")
    print("═"*60)

    client = httpx.Client(base_url=API_BASE, timeout=30)

    # ── Step 0: Health check ────────────────────────────────────────────────
    resp = client.get("/health")
    health = resp.json()
    print(f"\n  Server: {health['status']} | LND: {'online' if health['lnd_online'] else 'offline'}")
    if not health["lnd_online"]:
        print("  ⚠️  LND offline. Start server with LND_USE_MOCK=true")

    # ── Step 1: Upload content ───────────────────────────────────────────────
    log(1, "Upload encrypted content")

    sample_content = (
        "# The Future of Bitcoin Micropayments\n\n"
        "Lightning Network enables instant, low-fee transactions at scale.\n"
        "This article explores the technical architecture of payment channels,\n"
        "routing algorithms, and the HTLC-based atomic swap mechanism.\n\n"
        "## Payment Channels\n\n"
        "A payment channel is established by both parties signing a 2-of-2\n"
        "multisig transaction that locks funds on-chain. Subsequent payments\n"
        "are off-chain balance updates, only settling the final state on-chain.\n\n"
        "## HTLC Mechanics\n\n"
        "Hash Time-Locked Contracts allow trustless multi-hop routing: each\n"
        "hop in the route conditionally forwards a payment, releasing funds\n"
        "only when the preimage of a hash is revealed — ensuring atomic execution.\n\n"
        "## Conclusion\n\n"
        "The combination of payment channels, HTLCs, and onion routing enables\n"
        "Bitcoin to function as a programmable micropayment rail for internet services.\n"
    ).encode("utf-8")

    resp = client.post(
        "/content/upload",
        files={"file": ("article.md", io.BytesIO(sample_content), "text/markdown")},
        data={
            "title":       "The Future of Bitcoin Micropayments",
            "description": "An in-depth article about Lightning Network architecture",
            "price_sats":  "100",          # 100 satoshis ~ fractions of a cent
            "algorithm":   "chacha20_poly1305",
        },
    )
    assert resp.status_code == 201, f"Upload failed: {resp.text}"
    upload_result = resp.json()
    content_id    = upload_result["content_id"]

    print(f"  ✅ content_id  : {content_id}")
    print(f"     title       : {upload_result['title']}")
    print(f"     price       : {upload_result['price_sats']} sats")
    print(f"     algorithm   : {upload_result['algorithm']}")
    print(f"     fingerprint : {upload_result['fingerprint']}")

    # ── Step 2: Get content metadata ─────────────────────────────────────────
    log(2, "Fetch content metadata (publicly available)")
    resp = client.get(f"/content/{content_id}")
    assert resp.status_code == 200
    meta = resp.json()
    print(f"  title         : {meta['title']}")
    print(f"  price         : {meta['price_sats']} sats")
    print(f"  size          : {meta['plaintext_size_bytes']} bytes")
    print(f"  content_type  : {meta['content_type']}")

    # ── Step 3: Request Lightning invoice ────────────────────────────────────
    log(3, "Request Lightning invoice")
    resp = client.post(
        f"/content/{content_id}/invoice",
        json={"session_id": SESSION_ID},
    )
    assert resp.status_code == 201, f"Invoice error: {resp.text}"
    invoice = resp.json()

    print(f"  ✅ invoice_id    : {invoice['invoice_id']}")
    print(f"     payment_hash  : {invoice['payment_hash'][:32]}...")
    print(f"     amount        : {invoice['amount_sats']} sats")
    print(f"     expires_at    : {invoice['expires_at']}")
    print(f"\n  BOLT-11 (pay this):")
    print(f"  {invoice['payment_request']}\n")
    print(f"  (Mock LND will auto-settle this after ~5 seconds)")

    # ── Step 4: Poll for payment ─────────────────────────────────────────────
    log(4, "Poll for payment settlement")
    access_token = None
    for attempt in range(20):
        time.sleep(2)
        resp = client.get(
            f"/content/{content_id}/status",
            params={"session_id": SESSION_ID},
        )
        st = resp.json()

        if st["is_paid"]:
            access_token = st["access_token"]
            print(f"  ✅ Payment confirmed! (attempt {attempt+1})")
            print(f"     settled_at   : {st['settled_at']}")
            print(f"     access_token : {access_token[:40]}...")
            break
        elif st["is_expired"]:
            print("  ❌ Invoice expired!")
            return
        else:
            print(f"  ⏳ Waiting... (attempt {attempt+1}/20)")

    if not access_token:
        print("  ❌ Timed out waiting for payment")
        return

    # ── Step 5: Retrieve decryption key ──────────────────────────────────────
    log(5, "Retrieve decryption key")
    resp = client.get(
        f"/content/{content_id}/key",
        params={"access_token": access_token},
    )
    assert resp.status_code == 200, f"Key retrieval failed: {resp.text}"
    key_data = resp.json()
    key_hex  = key_data["key_hex"]

    print(f"  ✅ Key released!")
    print(f"     algorithm : {key_data['algorithm']}")
    print(f"     key (hex) : {key_hex[:32]}...  (32 bytes / 256 bits)")

    # ── Step 6: Download ciphertext ───────────────────────────────────────────
    log(6, "Download encrypted ciphertext")
    resp = client.get(f"/content/{content_id}/download")
    assert resp.status_code == 200
    enc_response = resp.json()

    chunk_info = f"{len(enc_response['chunks'])} chunks" if enc_response.get("chunks") else "single blob"
    print(f"  ✅ Downloaded encrypted content ({chunk_info})")
    if enc_response.get("ciphertext_b64"):
        ct_len = len(base64.b64decode(enc_response["ciphertext_b64"]))
        print(f"     ciphertext size: {ct_len} bytes")

    # ── Step 7: Decrypt locally ────────────────────────────────────────────────
    log(7, "Decrypt locally")
    plaintext = decrypt_content(enc_response, key_hex, content_id)
    recovered_text = plaintext.decode("utf-8")

    print(f"  ✅ Decryption successful!")
    print(f"     recovered {len(plaintext)} bytes")
    print(f"\n  {'─'*50}")
    print(f"  Decrypted content preview:")
    print(f"  {'─'*50}")
    for line in recovered_text.splitlines()[:8]:
        print(f"  {line}")
    print(f"  {'─'*50}")

    # Verify round-trip integrity
    assert plaintext == sample_content, "❌ Integrity check FAILED — content mismatch!"
    print(f"\n  🔐 Integrity check : ✅ PASSED — byte-for-byte match with original")

    # ── Step 8: Replay attack demo ────────────────────────────────────────────
    log(8, "Replay attack prevention demo")
    resp2 = client.get(
        f"/content/{content_id}/key",
        params={"access_token": access_token},
    )
    if resp2.status_code == 409:
        print(f"  ✅ Replay blocked correctly (HTTP 409 CONFLICT)")
        print(f"     {resp2.json()['detail']}")
    else:
        print(f"  ⚠️  Unexpected response: {resp2.status_code}")

    # ── Step 9: Access logs ────────────────────────────────────────────────────
    log(9, "Access audit log")
    resp = client.get(f"/content/{content_id}/access-logs")
    logs = resp.json()
    print(f"  {len(logs)} access log entries:")
    for entry in logs:
        print(f"    [{entry['timestamp']}] outcome={entry['outcome']}")

    print(f"\n{'═'*60}")
    print(f"  🎉 Full LECD flow complete!")
    print(f"     Paid {invoice['amount_sats']} sats → decrypted {len(plaintext)} bytes")
    print(f"{'═'*60}\n")

    client.close()


if __name__ == "__main__":
    main()
