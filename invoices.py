"""
LECD — routes/invoices.py
Invoice creation and payment status polling endpoints.

Flow
----
1. POST /content/{id}/invoice   → create a Lightning invoice for this content
2. GET  /content/{id}/status    → poll for settlement; returns access_token when paid
"""

import logging
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from config import settings
from crypto import issue_access_token
from database import Content, Invoice, get_db
from lightning import lnd
from models import InvoiceRequest, InvoiceResponse, PaymentStatusResponse

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/content", tags=["Invoices"])


# ── Create invoice ─────────────────────────────────────────────────────────────

@router.post(
    "/{content_id}/invoice",
    response_model=InvoiceResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate a Lightning invoice for content access",
    description=(
        "Creates a new LND invoice for the content's price. "
        "Each call issues a fresh invoice bound to the supplied session_id. "
        "Pay the returned payment_request to unlock the content."
    ),
)
def create_invoice(
    content_id: str,
    body:       InvoiceRequest,
    request:    Request,
    db:         Session = Depends(get_db),
):
    # ── Verify content exists ────────────────────────────────────────────────
    content = db.query(Content).filter(
        Content.id == content_id, Content.is_active == True
    ).first()
    if not content:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Content {content_id!r} not found",
        )

    # ── Check for an existing unpaid invoice (dedup) ─────────────────────────
    existing = (
        db.query(Invoice)
        .filter(
            Invoice.content_id == content_id,
            Invoice.session_id == body.session_id,
            Invoice.is_paid    == False,
            Invoice.is_expired == False,
        )
        .order_by(Invoice.created_at.desc())
        .first()
    )
    if existing:
        # Return the existing unpaid invoice rather than creating a duplicate
        logger.info(
            "Reusing existing invoice %s for content=%s session=%s",
            existing.id, content_id, body.session_id,
        )
        return InvoiceResponse(
            invoice_id      = existing.id,
            content_id      = content_id,
            payment_request = existing.payment_request,
            payment_hash    = existing.payment_hash,
            amount_sats     = existing.amount_sats,
            expires_at      = existing.expires_at,
            session_id      = existing.session_id,
        )

    # ── Create LND invoice ───────────────────────────────────────────────────
    memo = f"LECD: {content.title[:100]} [{content_id[:8]}]"
    try:
        ln_invoice = lnd.create_invoice(
            amount_sats    = content.price_sats,
            memo           = memo,
            expiry_seconds = settings.invoice_expiry_seconds,
        )
    except Exception as exc:
        logger.error("LND invoice creation failed: %s", exc)
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to create Lightning invoice. Is the LND node reachable?",
        )

    # ── Persist invoice record ───────────────────────────────────────────────
    invoice_record = Invoice(
        id              = str(uuid.uuid4()),
        content_id      = content_id,
        session_id      = body.session_id,
        payment_request = ln_invoice.payment_request,
        payment_hash    = ln_invoice.payment_hash,
        amount_sats     = ln_invoice.amount_sats,
        expires_at      = ln_invoice.expires_at,
    )
    db.add(invoice_record)
    db.commit()

    logger.info(
        "Created invoice %s for content=%s session=%s amount=%d sats hash=%s",
        invoice_record.id, content_id, body.session_id,
        ln_invoice.amount_sats, ln_invoice.payment_hash[:16],
    )

    return InvoiceResponse(
        invoice_id      = invoice_record.id,
        content_id      = content_id,
        payment_request = ln_invoice.payment_request,
        payment_hash    = ln_invoice.payment_hash,
        amount_sats     = ln_invoice.amount_sats,
        expires_at      = ln_invoice.expires_at,
        session_id      = body.session_id,
    )


# ── Payment status ─────────────────────────────────────────────────────────────

@router.get(
    "/{content_id}/status",
    response_model=PaymentStatusResponse,
    summary="Check payment status for a content + session",
    description=(
        "Poll this endpoint after paying the invoice. "
        "Once settled, an access_token is included in the response — "
        "pass it to GET /content/{id}/key to retrieve the decryption key."
    ),
)
def payment_status(
    content_id: str,
    session_id: str,
    db:         Session = Depends(get_db),
):
    # Find the most recent invoice for this (content, session)
    invoice = (
        db.query(Invoice)
        .filter(
            Invoice.content_id == content_id,
            Invoice.session_id == session_id,
        )
        .order_by(Invoice.created_at.desc())
        .first()
    )
    if not invoice:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No invoice found for content={content_id!r} session={session_id!r}",
        )

    access_token = None

    # If already paid in our DB, just issue/re-issue the token
    if invoice.is_paid:
        access_token = _issue_token(invoice)
        return _status_response(invoice, access_token)

    # Otherwise, poll LND for fresh state
    try:
        ln_status = lnd.get_invoice_status(invoice.payment_hash)
    except Exception as exc:
        logger.warning("LND status poll failed for hash=%s: %s", invoice.payment_hash[:16], exc)
        # Return our last known DB state rather than erroring out
        return _status_response(invoice, access_token=None)

    # ── Update DB if newly settled ───────────────────────────────────────────
    if ln_status.is_settled and not invoice.is_paid:
        invoice.is_paid    = True
        invoice.settled_at = ln_status.settled_at or datetime.utcnow()
        db.commit()
        logger.info("Invoice %s marked PAID", invoice.id)
        access_token = _issue_token(invoice)

    elif ln_status.is_cancelled and not invoice.is_expired:
        invoice.is_expired = True
        db.commit()
        logger.info("Invoice %s marked EXPIRED/CANCELLED", invoice.id)

    return _status_response(invoice, access_token)


# ── Internal helpers ──────────────────────────────────────────────────────────

def _issue_token(invoice: Invoice) -> str:
    """Issue a signed access token for an already-paid invoice."""
    return issue_access_token(
        content_id = invoice.content_id,
        invoice_id = invoice.id,
        session_id = invoice.session_id,
    )


def _status_response(invoice: Invoice, access_token) -> PaymentStatusResponse:
    return PaymentStatusResponse(
        invoice_id     = invoice.id,
        content_id     = invoice.content_id,
        payment_hash   = invoice.payment_hash,
        amount_sats    = invoice.amount_sats,
        is_paid        = invoice.is_paid,
        is_expired     = invoice.is_expired,
        key_retrieved  = invoice.key_retrieved,
        settled_at     = invoice.settled_at,
        access_token   = access_token,
    )
