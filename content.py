"""
LECD — routes/content.py
Content upload (encrypt + store) and encrypted content download endpoints.
"""

import json
import logging
import uuid
from pathlib import Path
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from config import settings
from crypto import (
    content_fingerprint,
    encrypt_chunks,
    encrypt_content,
    serialise_payload,
)
from database import Content, get_db
from key_manager import generate_and_store_key
from models import (
    ContentMetadata,
    ContentUploadResponse,
    EncryptedContentResponse,
    ErrorResponse,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/content", tags=["Content"])


# ── Upload ─────────────────────────────────────────────────────────────────────

@router.post(
    "/upload",
    response_model=ContentUploadResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload and encrypt a content item",
    description=(
        "Accepts a multipart upload. The plaintext file is encrypted immediately "
        "and the ciphertext stored on disk. The plaintext is never written to disk."
    ),
)
async def upload_content(
    request:     Request,
    file:        UploadFile  = File(..., description="File to encrypt and store"),
    title:       str         = Form(..., description="Human-readable title"),
    description: Optional[str] = Form(None),
    price_sats:  int         = Form(..., gt=0, description="Price in satoshis"),
    algorithm:   str         = Form("chacha20_poly1305", description="Encryption algorithm"),
    chunk_size:  Optional[int] = Form(None, description="Override chunk size in bytes (0 = no chunking)"),
    db:          Session     = Depends(get_db),
):
    # ── Read plaintext ──────────────────────────────────────────────────────
    plaintext = await file.read()
    if len(plaintext) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.max_upload_bytes} bytes",
        )
    if len(plaintext) == 0:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="File is empty")

    # ── Assign content ID ───────────────────────────────────────────────────
    content_id    = str(uuid.uuid4())
    fingerprint   = content_fingerprint(plaintext)
    content_type  = file.content_type or "application/octet-stream"

    # ── Generate and store a wrapped symmetric key ──────────────────────────
    # Returns the plaintext key for this one operation only
    plaintext_key = generate_and_store_key(content_id, db)

    # ── Encrypt ─────────────────────────────────────────────────────────────
    effective_chunk_size = chunk_size if chunk_size and chunk_size > 0 else settings.chunk_size_bytes
    use_chunks = len(plaintext) > effective_chunk_size

    if use_chunks:
        chunks = encrypt_chunks(
            data       = plaintext,
            key        = plaintext_key,
            chunk_size = effective_chunk_size,
            algorithm  = algorithm,
            content_id = content_id,
        )
        chunk_count = len(chunks)
        storage_data = json.dumps({"type": "chunked", "chunks": chunks})
    else:
        aad     = content_id.encode()
        payload = encrypt_content(plaintext, plaintext_key, algorithm=algorithm, aad=aad)
        storage_data = json.dumps({"type": "single", "payload": serialise_payload(payload)})
        chunk_count  = 1

    # ── Persist to disk ─────────────────────────────────────────────────────
    storage_dir  = Path(settings.content_storage_path)
    storage_path = storage_dir / f"{content_id}.enc"
    storage_path.write_text(storage_data, encoding="utf-8")

    # ── Persist metadata to DB ───────────────────────────────────────────────
    content_record = Content(
        id                   = content_id,
        title                = title,
        description          = description,
        content_type         = content_type,
        price_sats           = price_sats,
        encrypted_file_path  = str(storage_path),
        plaintext_size_bytes = len(plaintext),
        chunk_count          = chunk_count,
        algorithm            = algorithm,
    )
    db.add(content_record)
    db.commit()

    logger.info(
        "Uploaded content_id=%s title=%r size=%d chunks=%d price=%d sats",
        content_id, title, len(plaintext), chunk_count, price_sats,
    )

    # Explicitly zero out the plaintext key from memory (best-effort in CPython)
    del plaintext_key

    return ContentUploadResponse(
        content_id  = content_id,
        title       = title,
        price_sats  = price_sats,
        chunk_count = chunk_count,
        algorithm   = algorithm,
        fingerprint = fingerprint,
    )


# ── Metadata ──────────────────────────────────────────────────────────────────

@router.get(
    "/{content_id}",
    response_model=ContentMetadata,
    summary="Get content metadata (price, type, size)",
)
def get_content_metadata(content_id: str, db: Session = Depends(get_db)):
    record = _get_content_or_404(content_id, db)
    return record


# ── Download encrypted content ────────────────────────────────────────────────

@router.get(
    "/{content_id}/download",
    response_model=EncryptedContentResponse,
    summary="Download the encrypted ciphertext (no payment required)",
    description=(
        "Returns the encrypted content blob. Without the decryption key "
        "(obtained after payment), this is computationally useless to an attacker."
    ),
)
def download_encrypted(content_id: str, db: Session = Depends(get_db)):
    record       = _get_content_or_404(content_id, db)
    storage_path = Path(record.encrypted_file_path)

    if not storage_path.exists():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted content file not found on disk",
        )

    storage_data = json.loads(storage_path.read_text(encoding="utf-8"))

    if storage_data["type"] == "chunked":
        return EncryptedContentResponse(
            content_id   = content_id,
            algorithm    = record.algorithm,
            chunk_count  = record.chunk_count,
            content_type = record.content_type,
            chunks       = storage_data["chunks"],
        )
    else:
        p = storage_data["payload"]
        return EncryptedContentResponse(
            content_id    = content_id,
            algorithm     = record.algorithm,
            chunk_count   = 1,
            content_type  = record.content_type,
            ciphertext_b64 = p["ciphertext_b64"],
            nonce_hex      = p["nonce_hex"],
        )


# ── List active content ────────────────────────────────────────────────────────

@router.get(
    "/",
    response_model=list[ContentMetadata],
    summary="List all available content items",
)
def list_content(
    skip:  int = 0,
    limit: int = 50,
    db:    Session = Depends(get_db),
):
    records = (
        db.query(Content)
        .filter(Content.is_active == True)
        .order_by(Content.created_at.desc())
        .offset(skip)
        .limit(min(limit, 200))
        .all()
    )
    return records


# ── Internal helpers ──────────────────────────────────────────────────────────

def _get_content_or_404(content_id: str, db: Session) -> Content:
    record = db.query(Content).filter(
        Content.id == content_id, Content.is_active == True
    ).first()
    if not record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Content {content_id!r} not found",
        )
    return record
