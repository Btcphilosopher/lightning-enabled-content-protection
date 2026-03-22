"""
LECD — crypto.py
Encryption, decryption, and key-management primitives.

Algorithm choices
-----------------
Content encryption  : ChaCha20-Poly1305 (AEAD, 256-bit key, 96-bit nonce)
                      Fallback option  : AES-256-GCM
Key derivation      : HKDF-SHA256 (RFC 5869) — derives per-content keys
                      from a master secret without storing raw keys.
Key encryption      : ChaCha20-Poly1305 applied to the symmetric key bytes,
                      using a KEK derived from the master secret.
Token signing       : HMAC-SHA256 with a dedicated token secret.

Security properties
-------------------
* Every content item gets a unique random 256-bit symmetric key.
* Keys are derived or encrypted before storage — the DB never holds plaintext keys.
* All encryption is authenticated (AEAD): ciphertext integrity is verified on decryption.
* Nonces are randomly generated per operation and stored alongside ciphertext.
* Access tokens carry an expiry timestamp and are HMAC-signed to prevent forgery.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config import settings


# ── Constants ─────────────────────────────────────────────────────────────────

CHACHA_KEY_BYTES   = 32   # 256-bit ChaCha20-Poly1305 key
CHACHA_NONCE_BYTES = 12   # 96-bit nonce (IETF variant)
AES_KEY_BYTES      = 32   # 256-bit AES-GCM key
AES_NONCE_BYTES    = 12   # 96-bit GCM nonce (recommended)

SUPPORTED_ALGORITHMS = {"chacha20_poly1305", "aes_gcm"}


# ── Data containers ───────────────────────────────────────────────────────────

@dataclass
class EncryptedPayload:
    """All data required to decrypt a single encrypted blob."""
    algorithm: str          # "chacha20_poly1305" | "aes_gcm"
    ciphertext: bytes       # encrypted content (includes authentication tag)
    nonce: bytes            # unique nonce for this encryption operation
    aad: Optional[bytes]    # additional authenticated data (e.g., content_id)


@dataclass
class EncryptedKey:
    """The symmetric content key, itself encrypted with the master KEK."""
    encrypted_key: bytes    # ciphertext of the 32-byte symmetric key
    nonce: bytes            # nonce used to encrypt the key
    hkdf_salt: bytes        # salt used to derive the KEK from master_secret


@dataclass
class AccessToken:
    """
    Signed, time-limited token that authorises key retrieval for one invoice.
    Serialised as a base64url-encoded JSON payload + HMAC signature.
    """
    content_id: str
    invoice_id: str
    session_id: str
    expires_at: int         # Unix timestamp


# ── Key generation ────────────────────────────────────────────────────────────

def generate_content_key() -> bytes:
    """Generate a cryptographically random 256-bit symmetric key."""
    return secrets.token_bytes(CHACHA_KEY_BYTES)


# ── HKDF key derivation ───────────────────────────────────────────────────────

def derive_kek(salt: bytes) -> bytes:
    """
    Derive a 256-bit Key-Encryption Key (KEK) from the master secret using HKDF-SHA256.

    The salt ensures that each derivation is unique; the info string binds the
    derived key to the LECD key-encryption context so it cannot be confused with
    keys derived for other purposes.
    """
    hkdf = HKDF(
        algorithm=SHA256(),
        length=CHACHA_KEY_BYTES,
        salt=salt,
        info=b"lecd-key-encryption-key-v1",
    )
    return hkdf.derive(settings.master_secret)


# ── Key wrapping / unwrapping ─────────────────────────────────────────────────

def wrap_key(plaintext_key: bytes) -> EncryptedKey:
    """
    Encrypt (wrap) a plaintext symmetric key under the master KEK.
    Returns an EncryptedKey that is safe to store in the database.
    """
    salt  = secrets.token_bytes(32)
    nonce = secrets.token_bytes(CHACHA_NONCE_BYTES)
    kek   = derive_kek(salt)

    cipher = ChaCha20Poly1305(kek)
    encrypted_key = cipher.encrypt(nonce, plaintext_key, None)

    return EncryptedKey(encrypted_key=encrypted_key, nonce=nonce, hkdf_salt=salt)


def unwrap_key(wrapped: EncryptedKey) -> bytes:
    """
    Decrypt (unwrap) a stored EncryptedKey back to the plaintext symmetric key.
    Raises cryptography.exceptions.InvalidTag if the ciphertext is tampered.
    """
    kek    = derive_kek(wrapped.hkdf_salt)
    cipher = ChaCha20Poly1305(kek)
    return cipher.decrypt(wrapped.nonce, wrapped.encrypted_key, None)


# ── Content encryption ────────────────────────────────────────────────────────

def encrypt_content(
    plaintext: bytes,
    key: bytes,
    algorithm: str = "chacha20_poly1305",
    aad: Optional[bytes] = None,
) -> EncryptedPayload:
    """
    Encrypt arbitrary plaintext bytes under a 256-bit symmetric key.

    Parameters
    ----------
    plaintext : raw content bytes
    key       : 32-byte symmetric key
    algorithm : "chacha20_poly1305" (preferred) or "aes_gcm"
    aad       : optional additional authenticated data bound to the ciphertext
                (e.g., content_id — decryption will fail if this is altered)

    Returns
    -------
    EncryptedPayload containing ciphertext + nonce + algorithm tag
    """
    if algorithm not in SUPPORTED_ALGORITHMS:
        raise ValueError(f"Unsupported algorithm: {algorithm!r}. Choose from {SUPPORTED_ALGORITHMS}")

    if algorithm == "chacha20_poly1305":
        nonce  = secrets.token_bytes(CHACHA_NONCE_BYTES)
        cipher = ChaCha20Poly1305(key)
    else:  # aes_gcm
        nonce  = secrets.token_bytes(AES_NONCE_BYTES)
        cipher = AESGCM(key)

    ciphertext = cipher.encrypt(nonce, plaintext, aad)
    return EncryptedPayload(algorithm=algorithm, ciphertext=ciphertext, nonce=nonce, aad=aad)


def decrypt_content(payload: EncryptedPayload, key: bytes) -> bytes:
    """
    Decrypt an EncryptedPayload. Raises InvalidTag if the key is wrong or
    the ciphertext / AAD has been tampered with.
    """
    if payload.algorithm == "chacha20_poly1305":
        cipher = ChaCha20Poly1305(key)
    elif payload.algorithm == "aes_gcm":
        cipher = AESGCM(key)
    else:
        raise ValueError(f"Unknown algorithm: {payload.algorithm!r}")

    return cipher.decrypt(payload.nonce, payload.ciphertext, payload.aad)


# ── Chunked encryption ────────────────────────────────────────────────────────

def encrypt_chunks(
    data: bytes,
    key: bytes,
    chunk_size: int,
    algorithm: str = "chacha20_poly1305",
    content_id: str = "",
) -> list[dict]:
    """
    Split `data` into chunks of `chunk_size` bytes and encrypt each independently.

    Each chunk carries its own nonce, making individual chunks verifiable and
    enabling pay-per-chunk streaming without decrypting the whole file.

    Returns a list of dicts:
        { "index": int, "nonce_hex": str, "ciphertext_b64": str }
    """
    chunks = []
    for idx, offset in enumerate(range(0, len(data), chunk_size)):
        chunk_plain = data[offset : offset + chunk_size]
        # Bind each chunk to (content_id, chunk_index) so chunks cannot be swapped
        aad = f"{content_id}:chunk:{idx}".encode()
        payload = encrypt_content(chunk_plain, key, algorithm, aad=aad)
        chunks.append({
            "index":         idx,
            "nonce_hex":     payload.nonce.hex(),
            "ciphertext_b64": base64.b64encode(payload.ciphertext).decode(),
            "algorithm":     algorithm,
        })
    return chunks


def decrypt_chunk(
    chunk_dict: dict,
    key: bytes,
    content_id: str = "",
) -> bytes:
    """Decrypt a single chunk dict produced by encrypt_chunks."""
    nonce      = bytes.fromhex(chunk_dict["nonce_hex"])
    ciphertext = base64.b64decode(chunk_dict["ciphertext_b64"])
    algorithm  = chunk_dict.get("algorithm", "chacha20_poly1305")
    aad        = f"{content_id}:chunk:{chunk_dict['index']}".encode()

    payload = EncryptedPayload(
        algorithm=algorithm, ciphertext=ciphertext, nonce=nonce, aad=aad
    )
    return decrypt_content(payload, key)


# ── Serialisation helpers ─────────────────────────────────────────────────────

def serialise_payload(payload: EncryptedPayload) -> dict:
    """Convert EncryptedPayload to a JSON-serialisable dict."""
    return {
        "algorithm":      payload.algorithm,
        "ciphertext_b64": base64.b64encode(payload.ciphertext).decode(),
        "nonce_hex":      payload.nonce.hex(),
        "aad_hex":        payload.aad.hex() if payload.aad else None,
    }


def deserialise_payload(d: dict) -> EncryptedPayload:
    """Reconstruct an EncryptedPayload from its serialised dict form."""
    return EncryptedPayload(
        algorithm  = d["algorithm"],
        ciphertext = base64.b64decode(d["ciphertext_b64"]),
        nonce      = bytes.fromhex(d["nonce_hex"]),
        aad        = bytes.fromhex(d["aad_hex"]) if d.get("aad_hex") else None,
    )


# ── Access tokens ─────────────────────────────────────────────────────────────

def _token_hmac(payload_bytes: bytes) -> str:
    """Compute HMAC-SHA256 over payload bytes using the token secret."""
    mac = hmac.new(
        settings.token_secret.encode(),
        payload_bytes,
        hashlib.sha256,
    )
    return mac.hexdigest()


def issue_access_token(
    content_id: str,
    invoice_id: str,
    session_id: str,
    ttl: int = None,
) -> str:
    """
    Issue a signed access token that authorises key retrieval.

    Format: base64url( JSON payload ) + "." + HMAC-SHA256 hex

    The token is opaque to the client — it cannot forge a valid token
    without knowing the token_secret.
    """
    ttl = ttl or settings.token_ttl_seconds
    token = AccessToken(
        content_id = content_id,
        invoice_id = invoice_id,
        session_id = session_id,
        expires_at = int(time.time()) + ttl,
    )
    payload = {
        "content_id": token.content_id,
        "invoice_id": token.invoice_id,
        "session_id": token.session_id,
        "expires_at": token.expires_at,
    }
    payload_bytes  = json.dumps(payload, separators=(",", ":")).encode()
    payload_b64    = base64.urlsafe_b64encode(payload_bytes).decode()
    signature      = _token_hmac(payload_bytes)
    return f"{payload_b64}.{signature}"


def verify_access_token(token_str: str) -> Optional[AccessToken]:
    """
    Verify a signed access token.

    Returns AccessToken if the signature is valid and the token has not expired.
    Returns None otherwise (never raises — callers should treat None as denied).
    """
    try:
        payload_b64, signature = token_str.rsplit(".", 1)
        payload_bytes = base64.urlsafe_b64decode(payload_b64 + "==")

        expected_sig = _token_hmac(payload_bytes)
        if not hmac.compare_digest(signature, expected_sig):
            return None  # signature mismatch — likely forged

        data = json.loads(payload_bytes)
        if int(time.time()) > data["expires_at"]:
            return None  # token expired

        return AccessToken(
            content_id = data["content_id"],
            invoice_id = data["invoice_id"],
            session_id = data["session_id"],
            expires_at = data["expires_at"],
        )
    except Exception:
        return None


# ── Content ID fingerprint ────────────────────────────────────────────────────

def content_fingerprint(data: bytes) -> str:
    """SHA-256 fingerprint of content bytes — for deduplication / integrity check."""
    return hashlib.sha256(data).hexdigest()
