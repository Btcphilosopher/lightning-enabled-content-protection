"""
LECD — models.py
Pydantic v2 request/response schemas for the API layer.
"""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field, field_validator


# ── Content ───────────────────────────────────────────────────────────────────

class ContentUploadRequest(BaseModel):
    title:        str = Field(..., min_length=1, max_length=256)
    description:  Optional[str] = Field(None, max_length=2048)
    price_sats:   int = Field(..., gt=0, description="Price in satoshis")
    algorithm:    str = Field("chacha20_poly1305", description="Encryption algorithm")
    chunk_size:   Optional[int] = Field(None, gt=0, description="Override chunk size in bytes")

    @field_validator("algorithm")
    @classmethod
    def validate_algorithm(cls, v: str) -> str:
        allowed = {"chacha20_poly1305", "aes_gcm"}
        if v not in allowed:
            raise ValueError(f"algorithm must be one of {allowed}")
        return v


class ContentMetadata(BaseModel):
    id:                   str
    title:                str
    description:          Optional[str]
    content_type:         str
    price_sats:           int
    plaintext_size_bytes: int
    chunk_count:          int
    algorithm:            str
    is_active:            bool
    created_at:           datetime

    class Config:
        from_attributes = True


class ContentUploadResponse(BaseModel):
    content_id:   str
    title:        str
    price_sats:   int
    chunk_count:  int
    algorithm:    str
    fingerprint:  str   # SHA-256 of the original plaintext
    message:      str = "Content uploaded and encrypted successfully"


# ── Invoices ──────────────────────────────────────────────────────────────────

class InvoiceRequest(BaseModel):
    session_id: str = Field(
        ..., min_length=1, max_length=256,
        description="Opaque client session or user identifier"
    )


class InvoiceResponse(BaseModel):
    invoice_id:      str
    content_id:      str
    payment_request: str     # BOLT-11 invoice string
    payment_hash:    str
    amount_sats:     int
    expires_at:      datetime
    session_id:      str


# ── Payment status ────────────────────────────────────────────────────────────

class PaymentStatusResponse(BaseModel):
    invoice_id:      str
    content_id:      str
    payment_hash:    str
    amount_sats:     int
    is_paid:         bool
    is_expired:      bool
    key_retrieved:   bool
    settled_at:      Optional[datetime]
    access_token:    Optional[str] = Field(
        None,
        description="Issued once paid — use to retrieve the decryption key"
    )


# ── Key retrieval ─────────────────────────────────────────────────────────────

class KeyRequest(BaseModel):
    access_token: str = Field(..., description="Token obtained from the payment status endpoint")


class KeyResponse(BaseModel):
    content_id:   str
    key_hex:      str   # hex-encoded 32-byte symmetric key
    algorithm:    str
    message:      str = "Decryption key released. Keep this secret."


# ── Encrypted content download ────────────────────────────────────────────────

class EncryptedContentResponse(BaseModel):
    content_id:       str
    algorithm:        str
    chunk_count:      int
    content_type:     str
    # For single-chunk content: inline ciphertext
    ciphertext_b64:   Optional[str] = None
    nonce_hex:        Optional[str] = None
    # For chunked content: list of chunk descriptors
    chunks:           Optional[list[dict]] = None


# ── Health check ──────────────────────────────────────────────────────────────

class HealthResponse(BaseModel):
    status:       str
    version:      str
    lnd_online:   bool
    db_online:    bool


# ── Access log ────────────────────────────────────────────────────────────────

class AccessLogEntry(BaseModel):
    id:         int
    content_id: str
    invoice_id: str
    session_id: str
    outcome:    str
    client_ip:  Optional[str]
    timestamp:  datetime

    class Config:
        from_attributes = True


# ── Error response ────────────────────────────────────────────────────────────

class ErrorResponse(BaseModel):
    error:   str
    detail:  Optional[str] = None
