"""Verification orchestration service for uploaded e-Aadhaar PDF bytes."""

from __future__ import annotations

from fastapi import HTTPException

from .main import run_pipeline
from .pdf_utils import (
    get_aadhaar_pdf_passwords,
    open_pdf_document,
    password_required_error,
    signed_by_uidai,
)

def process_aadhaar_bytes(
    file_bytes: bytes,
    expected_name: str,
    expected_dob: str,
    manual_pwd: str | None = None,
) -> dict:
    
    has_manual_pwd = manual_pwd is not None
    passwords = get_aadhaar_pdf_passwords(
        expected_name.strip(),
        expected_dob.strip(),
        manual_password=manual_pwd,
    )

    try:
        if not signed_by_uidai(file_bytes, passwords, has_manual_password=has_manual_pwd):
            raise HTTPException(
                status_code=400,
                detail=(
                    "PDF is not digitally signed by UIDAI or DigiLocker / Government of India. "
                    "Only genuine e-Aadhaar PDFs are accepted."
                ),
            )

        pdf_doc = open_pdf_document(
            pdf_input=file_bytes,
            passwords=passwords,
            has_manual_password=has_manual_pwd,
        )

        bitmap = None
        full_text = ""
        extracted_text = ""
        h, w = 0, 0

        try:
            if len(pdf_doc) == 0:
                raise HTTPException(status_code=400, detail="PDF has no pages.")
            first_page = pdf_doc[0]
            w, h = first_page.get_size()

            try:
                textpage = first_page.get_textpage()
                full_text = textpage.get_text_range()
                if h > w:
                    extracted_text = textpage.get_text_bounded(left=0, bottom=0, right=w, top=h * 0.40)
                else:
                    extracted_text = full_text
                if not extracted_text.strip():
                    extracted_text = full_text
            except Exception:
                extracted_text = ""
                full_text = ""

            if h > w:
                bitmap = first_page.render(scale=200 / 72, rotation=0, crop=(0, 0, 0, h * 0.50))
            else:
                bitmap = first_page.render(scale=200 / 72, rotation=0)
            target_image = bitmap.to_numpy()
        finally:
            del bitmap
            pdf_doc.close()

        result = run_pipeline(
            image=target_image,
            expected_name=expected_name.strip() or None,
            expected_dob=expected_dob.strip() or None,
            pdf_text=extracted_text,
        )

        if "Unable to read" in result.get("verdict_reason", "") and h > w:
            fallback_doc = open_pdf_document(file_bytes, passwords, has_manual_password=has_manual_pwd)
            fb_bitmap = None
            try:
                fb_page = fallback_doc[0]
                fb_bitmap = fb_page.render(scale=200 / 72, rotation=0)
                fb_image = fb_bitmap.to_numpy()
                fallback_res = run_pipeline(
                    image=fb_image,
                    expected_name=expected_name.strip() or None,
                    expected_dob=expected_dob.strip() or None,
                    pdf_text=full_text or extracted_text,
                )
                if fallback_res.get("verdict") == "PASS":
                    result = fallback_res
            finally:
                del fb_bitmap
                fallback_doc.close()

        del target_image
        return result

    except HTTPException:
        raise
    except Exception as e:
        err_msg = str(e).lower()
        if (
            "authentication failed" in err_msg
            or "incorrect password" in err_msg
            or "password" in err_msg
            or "pdfkeynotavailable" in type(e).__name__.lower()
        ):
            raise password_required_error(passwords, has_manual_pwd)
        raise HTTPException(status_code=500, detail=f"Verification failed: {e}")

