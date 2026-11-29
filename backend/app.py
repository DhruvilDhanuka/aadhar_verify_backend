"""
FastAPI backend for Aadhaar verification.

Zero-retention: uploaded PDFs are verified in-memory and immediately discarded.
No PII is logged or persisted.
"""

from __future__ import annotations

import shutil
from datetime import datetime

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware

from aadhar_verify.pdf_utils import (
    get_aadhaar_pdf_passwords,
    open_pdf_document,
    signed_by_uidai,
)
from aadhar_verify.service import process_aadhaar_bytes
from routers.emails import router as emails_router
from routers.verify import router as verify_router

__all__ = [
    "app",
    "get_aadhaar_pdf_passwords",
    "open_pdf_document",
    "process_aadhaar_bytes",
    "signed_by_uidai",
]

app = FastAPI(
    title="Aadhaar Verify API",
    description="Upload an official e-Aadhaar PDF and verify it against registration details.",
)

app.add_middleware(GZipMiddleware, minimum_size=1000)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(verify_router)
app.include_router(emails_router)


@app.get("/api/health")
async def health():
    """Health check endpoint."""
    return {
        "status": "ok",
        "timestamp": datetime.now().isoformat(),
    }
