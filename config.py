"""
LECD — Lightning Encrypted Content Delivery
config.py: Application settings loaded from environment variables.
"""

import os
import secrets
from pathlib import Path
from dataclasses import dataclass, field


@dataclass
class Settings:
    # ── Application ───────────────────────────────────────────────────────────
    app_name: str = "LECD - Lightning Encrypted Content Delivery"
    app_version: str = "1.0.0"
    debug: bool = field(default_factory=lambda: os.getenv("DEBUG", "false").lower() == "true")
    host: str = field(default_factory=lambda: os.getenv("HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: int(os.getenv("PORT", "8000")))

    # ── Database ──────────────────────────────────────────────────────────────
    database_url: str = field(
        default_factory=lambda: os.getenv("DATABASE_URL", "sqlite:///./lecd.db")
    )

    # ── Security ──────────────────────────────────────────────────────────────
    # Master secret for HKDF-derived per-content keys.
    # In production: source from HSM / secrets manager, NOT an env variable.
    master_secret: bytes = field(
        default_factory=lambda: bytes.fromhex(
            os.getenv("MASTER_SECRET", secrets.token_hex(32))
        )
    )

    # HMAC secret for signing access tokens (prevent forgery)
    token_secret: str = field(
        default_factory=lambda: os.getenv("TOKEN_SECRET", secrets.token_hex(32))
    )

    # Access token TTL in seconds (default: 1 hour)
    token_ttl_seconds: int = field(
        default_factory=lambda: int(os.getenv("TOKEN_TTL_SECONDS", "3600"))
    )

    # ── Lightning Network (LND REST API) ──────────────────────────────────────
    lnd_rest_url: str = field(
        default_factory=lambda: os.getenv("LND_REST_URL", "https://127.0.0.1:8080")
    )
    lnd_macaroon_hex: str = field(
        default_factory=lambda: os.getenv("LND_MACAROON_HEX", "")
    )
    lnd_tls_cert_path: str = field(
        default_factory=lambda: os.getenv(
            "LND_TLS_CERT_PATH", str(Path.home() / ".lnd" / "tls.cert")
        )
    )
    # Set False only in local dev with self-signed certs
    lnd_verify_tls: bool = field(
        default_factory=lambda: os.getenv("LND_VERIFY_TLS", "true").lower() == "true"
    )
    invoice_expiry_seconds: int = field(
        default_factory=lambda: int(os.getenv("INVOICE_EXPIRY_SECONDS", "3600"))
    )

    # ── Content Storage ───────────────────────────────────────────────────────
    content_storage_path: str = field(
        default_factory=lambda: os.getenv("CONTENT_STORAGE_PATH", "./content_store")
    )
    # Maximum single upload size (default: 100 MB)
    max_upload_bytes: int = field(
        default_factory=lambda: int(os.getenv("MAX_UPLOAD_BYTES", str(100 * 1024 * 1024)))
    )

    # ── Chunked Streaming ─────────────────────────────────────────────────────
    # Default encrypted chunk size for streaming delivery
    chunk_size_bytes: int = field(
        default_factory=lambda: int(os.getenv("CHUNK_SIZE_BYTES", str(512 * 1024)))
    )

    def __post_init__(self):
        Path(self.content_storage_path).mkdir(parents=True, exist_ok=True)


# Module-level singleton — import this everywhere
settings = Settings()
