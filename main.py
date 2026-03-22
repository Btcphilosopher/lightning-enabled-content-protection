"""
LECD — main.py
FastAPI application entry point.

Startup sequence
----------------
1. Initialise the database (create tables if needed)
2. Mount all route modules
3. Register middleware (CORS, logging)
4. Expose health check endpoint
"""

import logging
import sys
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from config import settings
from database import init_db
from lightning import lnd
from models import HealthResponse

# ── Logging ───────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("lecd")


# ── Lifespan ──────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting LECD v%s", settings.app_version)
    init_db()
    logger.info("Database initialised")

    if lnd.is_reachable():
        info = lnd.get_info()
        logger.info("LND connected — alias=%s", info.get("alias", "unknown"))
    else:
        logger.warning(
            "LND node unreachable at %s — invoice creation will fail. "
            "Set LND_USE_MOCK=true for development.",
            settings.lnd_rest_url,
        )
    yield
    logger.info("LECD shutting down")


# ── App ───────────────────────────────────────────────────────────────────────

app = FastAPI(
    title       = settings.app_name,
    version     = settings.app_version,
    description = (
        "**Lightning Encrypted Content Delivery (LECD)**\n\n"
        "Pay-to-decrypt infrastructure for digital content distribution.\n\n"
        "## Flow\n"
        "1. Upload encrypted content via `POST /content/upload`\n"
        "2. Request an invoice via `POST /content/{id}/invoice`\n"
        "3. Pay the Lightning invoice\n"
        "4. Poll `GET /content/{id}/status` for settlement + access token\n"
        "5. Retrieve decryption key via `GET /content/{id}/key`\n"
        "6. Download ciphertext from `GET /content/{id}/download` and decrypt locally\n"
    ),
    lifespan = lifespan,
    docs_url = "/docs",
    redoc_url= "/redoc",
)


# ── Middleware ────────────────────────────────────────────────────────────────

app.add_middleware(
    CORSMiddleware,
    allow_origins     = ["*"],   # Restrict in production
    allow_credentials = True,
    allow_methods     = ["*"],
    allow_headers     = ["*"],
)


# ── Routes ────────────────────────────────────────────────────────────────────

from routes.content  import router as content_router
from routes.invoices import router as invoices_router
from routes.keys     import router as keys_router

app.include_router(content_router)
app.include_router(invoices_router)
app.include_router(keys_router)


# ── Health check ──────────────────────────────────────────────────────────────

@app.get("/health", response_model=HealthResponse, tags=["System"])
def health_check():
    from database import engine
    db_ok = True
    try:
        with engine.connect() as conn:
            conn.execute(__import__("sqlalchemy").text("SELECT 1"))
    except Exception:
        db_ok = False

    return HealthResponse(
        status    = "ok" if db_ok else "degraded",
        version   = settings.app_version,
        lnd_online= lnd.is_reachable(),
        db_online = db_ok,
    )


@app.get("/", tags=["System"])
def root():
    return {
        "name":    settings.app_name,
        "version": settings.app_version,
        "docs":    "/docs",
    }


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host    = settings.host,
        port    = settings.port,
        reload  = settings.debug,
        log_level="debug" if settings.debug else "info",
    )
