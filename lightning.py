"""
LECD — lightning.py
LND REST API client for invoice generation and payment verification.

Authentication
--------------
LND uses macaroon-based auth. The admin macaroon is passed as a hex string
in the `Grpc-Metadata-Macaroon` header on every request.

TLS
---
LND exposes a self-signed TLS cert by default. In production, replace with a
CA-signed cert. The cert path is configurable via LND_TLS_CERT_PATH.

Invoice lifecycle
-----------------
1. POST /v1/invoices           → creates invoice, returns payment_request + r_hash
2. GET  /v1/invoice/{r_hash}   → polls settlement state
3. r_hash matches payment_hash in our DB for correlation

Reliability note
----------------
This client uses httpx with a short timeout. In production you'd use LND's
gRPC streaming endpoint (SubscribeInvoices) for real-time settlement events
rather than polling.
"""

import base64
import logging
from datetime import datetime, timedelta
from typing import Optional
from dataclasses import dataclass

import httpx

from config import settings

logger = logging.getLogger(__name__)


# ── Data containers ───────────────────────────────────────────────────────────

@dataclass
class LNInvoice:
    """Parsed LND invoice response."""
    payment_request: str    # BOLT-11 string the payer scans / pastes
    payment_hash:    str    # hex r_hash used for settlement polling
    amount_sats:     int
    expires_at:      datetime
    add_index:       int    # LND's sequential invoice index


@dataclass
class InvoiceStatus:
    payment_hash: str
    is_settled:   bool
    is_cancelled: bool
    amount_sats:  int
    settled_at:   Optional[datetime]


# ── LND client ────────────────────────────────────────────────────────────────

class LNDClient:
    """
    Thin async-compatible wrapper around the LND v1 REST API.
    All methods are synchronous; wrap in asyncio.to_thread if needed.
    """

    def __init__(self):
        self._base_url  = settings.lnd_rest_url.rstrip("/")
        self._macaroon  = settings.lnd_macaroon_hex
        self._tls_cert  = settings.lnd_tls_cert_path if settings.lnd_verify_tls else False

    def _headers(self) -> dict:
        return {
            "Grpc-Metadata-Macaroon": self._macaroon,
            "Content-Type":           "application/json",
        }

    def _get(self, path: str, **kwargs) -> dict:
        with httpx.Client(verify=self._tls_cert, timeout=15) as client:
            response = client.get(
                f"{self._base_url}{path}",
                headers=self._headers(),
                **kwargs,
            )
        response.raise_for_status()
        return response.json()

    def _post(self, path: str, body: dict, **kwargs) -> dict:
        with httpx.Client(verify=self._tls_cert, timeout=15) as client:
            response = client.post(
                f"{self._base_url}{path}",
                headers=self._headers(),
                json=body,
                **kwargs,
            )
        response.raise_for_status()
        return response.json()

    # ── Invoice creation ──────────────────────────────────────────────────────

    def create_invoice(
        self,
        amount_sats: int,
        memo: str = "",
        expiry_seconds: int = None,
    ) -> LNInvoice:
        """
        Create a new Lightning invoice.

        Parameters
        ----------
        amount_sats : amount in satoshis (must be > 0)
        memo        : human-readable description shown in wallets
        expiry_seconds : how long until the invoice expires

        Returns
        -------
        LNInvoice with payment_request and payment_hash
        """
        if amount_sats <= 0:
            raise ValueError("amount_sats must be positive")

        expiry = expiry_seconds or settings.invoice_expiry_seconds
        body   = {
            "value":  amount_sats,
            "memo":   memo[:639],    # LND memo limit is 639 bytes
            "expiry": expiry,
            "private": False,
        }
        data = self._post("/v1/invoices", body)

        # LND returns r_hash as base64 — convert to hex for readability
        r_hash_b64 = data["r_hash"]
        r_hash_hex = base64.b64decode(r_hash_b64).hex()

        return LNInvoice(
            payment_request = data["payment_request"],
            payment_hash    = r_hash_hex,
            amount_sats     = amount_sats,
            expires_at      = datetime.utcnow() + timedelta(seconds=expiry),
            add_index       = int(data.get("add_index", 0)),
        )

    # ── Invoice status polling ────────────────────────────────────────────────

    def get_invoice_status(self, payment_hash_hex: str) -> InvoiceStatus:
        """
        Look up an invoice by its payment hash and return settlement status.

        LND's REST API accepts the r_hash as a hex string at
        GET /v1/invoice/{r_hash_str}
        """
        # LND expects the hex payment_hash (r_hash_str endpoint)
        data = self._get(f"/v1/invoice/{payment_hash_hex}")

        settled_at = None
        if data.get("settle_date"):
            try:
                settled_at = datetime.utcfromtimestamp(int(data["settle_date"]))
            except (ValueError, TypeError):
                pass

        # LND invoice states: OPEN=0, SETTLED=1, CANCELLED=2, ACCEPTED=3
        state       = data.get("state", "OPEN")
        is_settled  = state == "SETTLED"
        is_cancelled = state == "CANCELLED"

        return InvoiceStatus(
            payment_hash = payment_hash_hex,
            is_settled   = is_settled,
            is_cancelled = is_cancelled,
            amount_sats  = int(data.get("value", 0)),
            settled_at   = settled_at,
        )

    # ── Node info ─────────────────────────────────────────────────────────────

    def get_info(self) -> dict:
        """Return basic node info — useful for health checks."""
        return self._get("/v1/getinfo")

    def is_reachable(self) -> bool:
        """Return True if the LND node is responding to API calls."""
        try:
            self.get_info()
            return True
        except Exception as exc:
            logger.warning("LND unreachable: %s", exc)
            return False


# ── Mock client (for development / testing without a live LND node) ───────────

class MockLNDClient(LNDClient):
    """
    In-memory mock that simulates LND invoice creation and automatic settlement.

    Invoices are 'auto-settled' after AUTO_SETTLE_SECONDS seconds to facilitate
    end-to-end testing without a real Lightning node.

    Usage: set LND_USE_MOCK=true in your environment.
    """

    AUTO_SETTLE_SECONDS = 5

    def __init__(self):
        self._invoices: dict[str, dict] = {}

    def create_invoice(
        self,
        amount_sats: int,
        memo: str = "",
        expiry_seconds: int = None,
    ) -> LNInvoice:
        import secrets, time
        payment_hash = secrets.token_hex(32)
        expiry       = expiry_seconds or settings.invoice_expiry_seconds
        created_at   = time.time()

        self._invoices[payment_hash] = {
            "payment_request": f"lnbcrt{amount_sats}n1mock_{payment_hash[:12]}",
            "payment_hash":    payment_hash,
            "amount_sats":     amount_sats,
            "memo":            memo,
            "created_at":      created_at,
            "expiry":          expiry,
            "is_settled":      False,
            "is_cancelled":    False,
        }
        logger.info("[MOCK] Created invoice hash=%s sats=%d", payment_hash[:16], amount_sats)
        return LNInvoice(
            payment_request = self._invoices[payment_hash]["payment_request"],
            payment_hash    = payment_hash,
            amount_sats     = amount_sats,
            expires_at      = datetime.utcnow() + timedelta(seconds=expiry),
            add_index       = len(self._invoices),
        )

    def get_invoice_status(self, payment_hash_hex: str) -> InvoiceStatus:
        import time
        inv = self._invoices.get(payment_hash_hex)
        if not inv:
            raise LookupError(f"Mock: unknown payment_hash {payment_hash_hex}")

        # Auto-settle after AUTO_SETTLE_SECONDS
        age        = time.time() - inv["created_at"]
        is_settled = age >= self.AUTO_SETTLE_SECONDS

        if is_settled and not inv["is_settled"]:
            inv["is_settled"] = True
            inv["settled_at"] = time.time()
            logger.info("[MOCK] Auto-settled invoice hash=%s", payment_hash_hex[:16])

        return InvoiceStatus(
            payment_hash = payment_hash_hex,
            is_settled   = inv["is_settled"],
            is_cancelled = inv["is_cancelled"],
            amount_sats  = inv["amount_sats"],
            settled_at   = (
                datetime.utcfromtimestamp(inv["settled_at"])
                if inv.get("settled_at") else None
            ),
        )

    def get_info(self) -> dict:
        return {"alias": "mock-lnd-node", "version": "mock", "synced_to_chain": True}

    def is_reachable(self) -> bool:
        return True

    def simulate_payment(self, payment_hash_hex: str):
        """Test helper: mark an invoice as immediately settled."""
        import time
        inv = self._invoices.get(payment_hash_hex)
        if not inv:
            raise LookupError(f"Unknown mock invoice: {payment_hash_hex}")
        inv["is_settled"] = True
        inv["settled_at"] = time.time()
        inv["created_at"] = 0  # force age > AUTO_SETTLE_SECONDS
        logger.info("[MOCK] Manually settled invoice hash=%s", payment_hash_hex[:16])


# ── Factory ───────────────────────────────────────────────────────────────────

import os

def get_lnd_client() -> LNDClient:
    """
    Return the appropriate LND client based on environment.
    Set LND_USE_MOCK=true to use the mock client.
    """
    if os.getenv("LND_USE_MOCK", "false").lower() == "true":
        return MockLNDClient()
    return LNDClient()


# Module-level singleton
lnd = get_lnd_client()
