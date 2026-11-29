"""Aadhaar PDF upload and verification endpoint."""

from __future__ import annotations

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from aadhar_verify.service import process_aadhaar_bytes

router = APIRouter(prefix="/api", tags=["verification"])

MAX_PDF_BYTES = 7 * 1024 * 1024  # 7 MB limit


@router.post("/verify")
async def verify(
    aadhaar_image: UploadFile = File(...),
    expected_name: str = Form(""),
    expected_dob: str = Form(""),
    password: str = Form(""),
):
    """Verify an uploaded e-Aadhaar PDF asynchronously with threadpool offloading."""
    content_type = (aadhaar_image.content_type or "").lower()
    filename = (aadhaar_image.filename or "").lower()

    if content_type != "application/pdf" and not filename.endswith(".pdf"):
        raise HTTPException(
            status_code=400,
            detail="Only PDF files are accepted (e-Aadhaar / DigiLocker / mAadhaar).",
        )

    file_bytes = await aadhaar_image.read()
    if len(file_bytes) == 0:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    if len(file_bytes) > MAX_PDF_BYTES:
        raise HTTPException(status_code=400, detail="File too large. Max 5 MB.")

    manual_pwd = password.strip() if password and password.strip() else None

    result = await run_in_threadpool(
        process_aadhaar_bytes,
        file_bytes=file_bytes,
        expected_name=expected_name,
        expected_dob=expected_dob,
        manual_pwd=manual_pwd,
    )
    return JSONResponse(content=result)

