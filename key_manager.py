"""
LECD — key_manager.py
Manages the lifecycle of per-content encryption keys.

Flow
----
Upload   : generate_and_store_key(content_id)  →  plaintext key (used once, then discarded)
Retrieval: retrieve_key(content_id)             →  plaintext key (only after payment check)
Rotation : rotate_key(content_id, new_key)      →  re-wraps with current master KEK

Keys at rest
------------
The plaintext symmetric key is NEVER written to disk or database.
Only the *wrapped* key (encrypted with the server's HKDF-derived KEK) is persisted.
The plaintext key exists in memory only for the duration of the content upload
encryption operation, and for the brief moment it is returned to an authorised caller.

Why HKDF + wrapping instead of direct storage?
-----------------------------------------------
* If the database is stolen, the attacker still needs the master_secret to unwrap keys.
* The master_secret lives only in the server's environment / HSM.
* Rotating the master_secret requires re-wrapping all keys — this is the intended path.
"""

import base64
import logging
from typing import Optional

from sqlalchemy.orm import Session

from crypto import (
    EncryptedKey,
    generate_content_key,
    unwrap_key,
    wrap_key,
)
from database import ContentKey

logger = logging.getLogger(__name__)


# ── Public API ─────────────────────────────────────────────────────────────────

def generate_and_store_key(content_id: str, db: Session) -> bytes:
    """
    Generate a fresh 256-bit symmetric key for `content_id`, wrap it under the
    master KEK, persist the wrapped form, and return the plaintext key.

    The plaintext key is returned so the caller can encrypt the content before
    discarding it — it is NOT stored anywhere by this function.

    Raises RuntimeError if a key already exists for this content_id.
    """
    existing = db.query(ContentKey).filter(ContentKey.content_id == content_id).first()
    if existing:
        raise RuntimeError(f"Key already exists for content_id={content_id!r}")

    plaintext_key = generate_content_key()
    wrapped       = wrap_key(plaintext_key)

    record = ContentKey(
        content_id        = content_id,
        encrypted_key_b64 = base64.b64encode(wrapped.encrypted_key).decode(),
        hkdf_salt_hex     = wrapped.hkdf_salt.hex(),
        key_nonce_hex     = wrapped.nonce.hex(),
    )
    db.add(record)
    db.commit()

    logger.info("Stored wrapped key for content_id=%s", content_id)
    return plaintext_key


def retrieve_key(content_id: str, db: Session) -> Optional[bytes]:
    """
    Look up the wrapped key for `content_id` and unwrap it to plaintext.

    Returns None if no key record is found.
    Raises cryptography.exceptions.InvalidTag if the wrapped key fails authentication
    (indicates DB tampering or master secret mismatch — treat as a hard error).

    IMPORTANT: Callers MUST verify payment before calling this function.
               This function does NOT perform any payment checks — that is the
               responsibility of the key-release API endpoint.
    """
    record = db.query(ContentKey).filter(ContentKey.content_id == content_id).first()
    if not record:
        logger.warning("No key record for content_id=%s", content_id)
        return None

    wrapped = EncryptedKey(
        encrypted_key = base64.b64decode(record.encrypted_key_b64),
        nonce         = bytes.fromhex(record.key_nonce_hex),
        hkdf_salt     = bytes.fromhex(record.hkdf_salt_hex),
    )
    plaintext_key = unwrap_key(wrapped)
    logger.debug("Unwrapped key for content_id=%s", content_id)
    return plaintext_key


def rotate_key(content_id: str, db: Session, new_key: Optional[bytes] = None) -> bytes:
    """
    Re-wrap the content key under the *current* master KEK (useful after
    rotating the master_secret) or replace it with a brand-new key.

    Returns the new plaintext key.

    Warning: If replacing the key entirely (new_key provided or generated),
    the encrypted content file must also be re-encrypted — content stored under
    the old key becomes permanently inaccessible.
    """
    record = db.query(ContentKey).filter(ContentKey.content_id == content_id).first()
    if not record:
        raise LookupError(f"No key record for content_id={content_id!r}")

    if new_key is None:
        # Re-wrap existing plaintext key under current KEK (master secret rotation)
        old_wrapped   = EncryptedKey(
            encrypted_key = base64.b64decode(record.encrypted_key_b64),
            nonce         = bytes.fromhex(record.key_nonce_hex),
            hkdf_salt     = bytes.fromhex(record.hkdf_salt_hex),
        )
        plaintext_key = unwrap_key(old_wrapped)
    else:
        # Fully replace with caller-supplied key (content must also be re-encrypted)
        plaintext_key = new_key

    new_wrapped = wrap_key(plaintext_key)

    record.encrypted_key_b64 = base64.b64encode(new_wrapped.encrypted_key).decode()
    record.hkdf_salt_hex      = new_wrapped.hkdf_salt.hex()
    record.key_nonce_hex      = new_wrapped.nonce.hex()
    db.commit()

    logger.info("Rotated key for content_id=%s", content_id)
    return plaintext_key


def delete_key(content_id: str, db: Session) -> bool:
    """
    Permanently delete the key record for `content_id`.
    After this call, the encrypted content is IRRECOVERABLY inaccessible.
    Returns True if a record was deleted, False if none found.
    """
    record = db.query(ContentKey).filter(ContentKey.content_id == content_id).first()
    if not record:
        return False
    db.delete(record)
    db.commit()
    logger.warning("Permanently deleted key for content_id=%s", content_id)
    return True
