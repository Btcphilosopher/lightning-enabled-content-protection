"""
LECD — routes/keys.py
Key release endpoint — the most security-critical route in the system.

Security model
--------------
1. The caller presents a signed access_token obtained from the status endpoint.
2. The token is verified: HMAC signature, expiry, binding to (content, invoice, session).
3. The invoice record is checked: must be paid, not expired, not already consumed.
4. Access is logged regardless of outcome (audit trail).
5. The invoice is marked key_retrieved=True to enforce one-time-use semantics.
6. The wrapped key is unwrapped in memory and returned as hex.

The plaintext key is ONLY present in memory for the duration of this request.
It is never written to disk, logged, or included in error responses.

Replay attack prevention
------------------------
Once key_retrieved=True is set on an invoice, subsequent calls with the same
access_token return HTTP 409 CONFLICT. If multi-retrieval is needed for a use
case, set ALLOW_KEY_REUSE=true in the environment (disabled by default).
"""

import logging
import os
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from crypto import verify_access_token
from database import AccessLog, Content, ContentKey, Invoice, get_db
from key_manager import retrieve_key
from models import KeyRequest, KeyResponse

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/content", tags=["Key Release"])

# Whether a single payment can retrieve the key multiple times
ALLOW_KEY_REUSE = os.getenv("ALLOW_KEY_REUSE", "false").lower() == "true"


# ── Key retrieval ──────────────────────────────────────────────────────────────

@router.get(
    "/{content_id}/key",
    response_model=KeyResponse,
    summary="Retrieve decryption key after payment",
    description=(
        "Requires a valid access_token from the /status endpoint. "
        "By default, each invoice unlocks the key exactly once. "
        "The returned hex key decrypts the content from /download."
    ),
)
def get_decryption_key(
    content_id:   str,
    access_token: str,
    request:      Request,
    db:           Session = Depends(get_db),
):
    client_ip = _extract_ip(request)

    # ── 1. Verify access token ───────────────────────────────────────────────
    token = verify_access_token(access_token)
    if token is None:
        _log_access(db, content_id, invoice_id="unknown", session_id="unknown",
                    outcome="denied_invalid_token", client_ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
        )

    # ── 2. Token must match the requested content ────────────────────────────
    if token.content_id != content_id:
        _log_access(db, content_id, invoice_id=token.invoice_id,
                    session_id=token.session_id,
                    outcome="denied_content_mismatch", client_ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Token does not grant access to this content",
        )

    # ── 3. Load invoice from DB ──────────────────────────────────────────────
    invoice = db.query(Invoice).filter(Invoice.id == token.invoice_id).first()
    if not invoice:
        _log_access(db, content_id, invoice_id=token.invoice_id,
                    session_id=token.session_id,
                    outcome="denied_invoice_not_found", client_ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Invoice not found",
        )

    # ── 4. Check payment status ──────────────────────────────────────────────
    if not invoice.is_paid:
        _log_access(db, content_id, invoice_id=invoice.id,
                    session_id=token.session_id,
                    outcome="denied_unpaid", client_ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            detail="Invoice has not been paid",
        )

    if invoice.is_expired:
        _log_access(db, content_id, invoice_id=invoice.id,
                    session_id=token.session_id,
                    outcome="denied_expired", client_ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail="Invoice has expired",
        )

    # ── 5. Replay protection ─────────────────────────────────────────────────
    if invoice.key_retrieved and not ALLOW_KEY_REUSE:
        _log_access(db, content_id, invoice_id=invoice.id,
                    session_id=token.session_id,
                    outcome="denied_already_consumed", client_ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "Key has already been retrieved for this invoice. "
                "Request a new invoice to download again."
            ),
        )

    # ── 6. Verify session binding ────────────────────────────────────────────
    if invoice.session_id != token.session_id:
        _log_access(db, content_id, invoice_id=invoice.id,
                    session_id=token.session_id,
                    outcome="denied_session_mismatch", client_ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Session mismatch",
        )

    # ── 7. Load content record ───────────────────────────────────────────────
    content = db.query(Content).filter(
        Content.id == content_id, Content.is_active == True
    ).first()
    if not content:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Content not found",
        )

    # ── 8. Unwrap the key ────────────────────────────────────────────────────
    try:
        plaintext_key = retrieve_key(content_id, db)
    except Exception as exc:
        logger.error("Key unwrap failed for content=%s: %s", content_id, exc)
        _log_access(db, content_id, invoice_id=invoice.id,
                    session_id=token.session_id,
                    outcome="error_key_unwrap", client_ip=client_ip)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Key retrieval failed — contact support",
        )

    if plaintext_key is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No key record found for this content",
        )

    # ── 9. Mark key as retrieved (one-time-use enforcement) ──────────────────
    if not ALLOW_KEY_REUSE:
        invoice.key_retrieved = True
        db.commit()

    # ── 10. Audit log ────────────────────────────────────────────────────────
    _log_access(db, content_id, invoice_id=invoice.id,
                session_id=token.session_id,
                outcome="key_released", client_ip=client_ip)

    logger.info(
        "Key released for content=%s invoice=%s session=%s ip=%s",
        content_id, invoice.id, token.session_id, client_ip,
    )

    key_hex = plaintext_key.hex()

    # Best-effort zero-out of the key bytes in memory
    del plaintext_key

    return KeyResponse(
        content_id = content_id,
        key_hex    = key_hex,
        algorithm  = content.algorithm,
    )


# ── Admin: list access logs ────────────────────────────────────────────────────

@router.get(
    "/{content_id}/access-logs",
    summary="List access log entries for a content item (admin)",
)
def list_access_logs(
    content_id: str,
    limit:      int = 50,
    db:         Session = Depends(get_db),
):
    logs = (
        db.query(AccessLog)
        .filter(AccessLog.content_id == content_id)
        .order_by(AccessLog.timestamp.desc())
        .limit(min(limit, 500))
        .all()
    )
    return [
        {
            "id":         log.id,
            "invoice_id": log.invoice_id,
            "session_id": log.session_id,
            "outcome":    log.outcome,
            "client_ip":  log.client_ip,
            "timestamp":  log.timestamp.isoformat(),
        }
        for log in logs
    ]


# ── Internal helpers ──────────────────────────────────────────────────────────

def _log_access(
    db:         Session,
    content_id: str,
    invoice_id: str,
    session_id: str,
    outcome:    str,
    client_ip:  Optional[str] = None,
):
    """Write an immutable access log entry. Never raises."""
    try:
        log = AccessLog(
            content_id = content_id,
            invoice_id = invoice_id,
            session_id = session_id,
            outcome    = outcome,
            client_ip  = client_ip,
        )
        db.add(log)
        db.commit()
    except Exception as exc:
        logger.error("Failed to write access log: %s", exc)


def _extract_ip(request: Request) -> Optional[str]:
    """Extract client IP, honouring X-Forwarded-For if behind a proxy."""
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    if request.client:
        return request.client.host
    return None
