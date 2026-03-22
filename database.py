"""
LECD — database.py
SQLAlchemy ORM models + session factory.

Tables
------
content     — encrypted blobs with pricing metadata
content_keys — encrypted per-content symmetric keys
invoices    — Lightning invoices linked to (content, session)
access_logs — audit trail of every key retrieval
"""

import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    Integer,
    LargeBinary,
    String,
    Text,
    create_engine,
    event,
)
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from config import settings


# ── Engine ────────────────────────────────────────────────────────────────────

engine = create_engine(
    settings.database_url,
    connect_args={"check_same_thread": False} if "sqlite" in settings.database_url else {},
    echo=settings.debug,
)

# Enable WAL mode for SQLite — better concurrent read performance
if "sqlite" in settings.database_url:
    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_conn, _):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


# ── Base ──────────────────────────────────────────────────────────────────────

class Base(DeclarativeBase):
    pass


# ── Models ────────────────────────────────────────────────────────────────────

class Content(Base):
    """
    Stores the encrypted content blob and its associated metadata.
    The raw plaintext is NEVER stored — only the ciphertext produced by
    the encryption layer (ChaCha20-Poly1305 or AES-GCM).
    """
    __tablename__ = "content"

    id: str = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    title: str = Column(String(256), nullable=False)
    description: Optional[str] = Column(Text, nullable=True)
    content_type: str = Column(String(128), nullable=False, default="application/octet-stream")

    # Price in satoshis
    price_sats: int = Column(Integer, nullable=False)

    # Path to the encrypted file on disk (avoids loading blobs into the DB)
    encrypted_file_path: str = Column(String(512), nullable=False)

    # Total size of the original plaintext, informational only
    plaintext_size_bytes: int = Column(Integer, nullable=False, default=0)

    # Number of encrypted chunks (1 for non-streamed content)
    chunk_count: int = Column(Integer, nullable=False, default=1)

    # Algorithm used: "chacha20_poly1305" | "aes_gcm"
    algorithm: str = Column(String(32), nullable=False, default="chacha20_poly1305")

    # Whether this content has been soft-deleted
    is_active: bool = Column(Boolean, nullable=False, default=True)

    created_at: datetime = Column(DateTime, nullable=False, default=datetime.utcnow)
    updated_at: datetime = Column(
        DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow
    )

    def __repr__(self) -> str:
        return f"<Content id={self.id!r} title={self.title!r} price={self.price_sats} sats>"


class ContentKey(Base):
    """
    Stores the encrypted symmetric key for each content item.

    Design: the raw symmetric key is NEVER stored in plaintext.
    It is encrypted with the server's master key (via HKDF-derived
    key-encryption key) so even DB compromise does not expose keys.
    """
    __tablename__ = "content_keys"

    content_id: str = Column(
        String(36), primary_key=True, nullable=False
    )
    # The symmetric key encrypted with the server KEK, base64-encoded
    encrypted_key_b64: str = Column(Text, nullable=False)
    # Salt used during HKDF derivation (hex-encoded)
    hkdf_salt_hex: str = Column(String(64), nullable=False)
    # Nonce used for encrypting the key itself (hex-encoded)
    key_nonce_hex: str = Column(String(48), nullable=False)
    created_at: datetime = Column(DateTime, nullable=False, default=datetime.utcnow)

    def __repr__(self) -> str:
        return f"<ContentKey content_id={self.content_id!r}>"


class Invoice(Base):
    """
    A Lightning Network invoice tied to a specific (content, session).
    Once `is_paid` is set True, the key release endpoint becomes accessible.
    """
    __tablename__ = "invoices"

    id: str = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    content_id: str = Column(String(36), nullable=False, index=True)

    # Opaque session/user identifier supplied by the client
    session_id: str = Column(String(256), nullable=False, index=True)

    # BOLT-11 payment request string
    payment_request: str = Column(Text, nullable=False)

    # LND's internal payment hash (hex), used for status polling
    payment_hash: str = Column(String(64), nullable=False, unique=True, index=True)

    # Amount in satoshis
    amount_sats: int = Column(Integer, nullable=False)

    # Payment state
    is_paid: bool = Column(Boolean, nullable=False, default=False)
    is_expired: bool = Column(Boolean, nullable=False, default=False)

    # When the invoice was settled (None until paid)
    settled_at: Optional[datetime] = Column(DateTime, nullable=True)

    # Timestamps
    created_at: datetime = Column(DateTime, nullable=False, default=datetime.utcnow)
    expires_at: Optional[datetime] = Column(DateTime, nullable=True)

    # One-time-use flag: once key has been retrieved, mark consumed
    key_retrieved: bool = Column(Boolean, nullable=False, default=False)

    def __repr__(self) -> str:
        return (
            f"<Invoice id={self.id!r} content={self.content_id!r} "
            f"paid={self.is_paid} hash={self.payment_hash[:16]!r}...>"
        )


class AccessLog(Base):
    """
    Immutable audit trail. One row per key retrieval attempt.
    Never delete rows from this table.
    """
    __tablename__ = "access_logs"

    id: int = Column(Integer, primary_key=True, autoincrement=True)
    content_id: str = Column(String(36), nullable=False, index=True)
    invoice_id: str = Column(String(36), nullable=False)
    session_id: str = Column(String(256), nullable=False)

    # Outcome: "key_released" | "denied_unpaid" | "denied_expired" | "denied_consumed"
    outcome: str = Column(String(64), nullable=False)

    # Optional client IP for abuse tracking
    client_ip: Optional[str] = Column(String(64), nullable=True)

    timestamp: datetime = Column(DateTime, nullable=False, default=datetime.utcnow)

    def __repr__(self) -> str:
        return f"<AccessLog content={self.content_id!r} outcome={self.outcome!r}>"


# ── Helpers ───────────────────────────────────────────────────────────────────

def get_db():
    """FastAPI dependency: yields a DB session and closes it after the request."""
    db: Session = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def init_db():
    """Create all tables. Call once at startup."""
    Base.metadata.create_all(bind=engine)
