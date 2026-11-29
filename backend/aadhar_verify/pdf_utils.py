"""PDF password generation, UIDAI signature verification, and PDFium rendering helpers."""

from __future__ import annotations

import io
import re
import pypdfium2 as pdfium
from fastapi import HTTPException
from pyhanko.pdf_utils.reader import PdfFileReader

UIDAI_DOMAINS = (
    "uidai.net.in",
    "uidai.gov.in",
    "digilocker.gov.in",
    "negd.gov.in",
    "nic.in",
    "meity.gov.in",
    "cca.gov.in",
)

UIDAI_ORGS = (
    "unique identification authority of india",
    "uidai",
    "UIDAI",
    "digilocker",
    "national e-governance division",
    "negd",
    "ministry of electronics and information technology",
    "NIC",
    "national informatics centre",
)


def password_required_error(passwords: list[str], has_manual_password: bool) -> HTTPException:
    """Build a structured HTTP 400 exception prompting the user for the PDF password."""
    if has_manual_password:
        pwd = passwords[0] if passwords else ""
        msg = (
            f"Unable to unlock password-protected e-Aadhaar PDF. "
            f"The password you entered ('{pwd}') was incorrect. "
            f"Please re-check your PDF password and try again."
        )
    else:
        attempted_pwd = passwords[0] if passwords else "FIRST4NAME+YYYY"
        msg = (
            f"This e-Aadhaar PDF is password-protected. Automated unlock with '{attempted_pwd}' did not succeed. "
            f"Please enter your PDF password manually below to proceed."
        )
    return HTTPException(
        status_code=400,
        detail={
            "code": "PASSWORD_REQUIRED",
            "message": msg,
        },
    )


def get_aadhaar_pdf_passwords(
    expected_name: str,
    expected_dob: str,
    manual_password: str | None = None,
) -> list[str]:
    """
    Generate candidate UIDAI e-Aadhaar passwords.
    Prioritizes manual_password if provided, followed by FIRST4NAME + YYYY variants.
    """
    passwords: list[str] = []
    if manual_password and manual_password.strip():
        pwd_clean = manual_password.strip().replace(" ", "").upper()
        pwd_clear_possible = manual_password.strip().replace(" ","")
        if pwd_clean:
            passwords.append(pwd_clean)
        if pwd_clear_possible and pwd_clear_possible not in passwords:
            passwords.append(pwd_clear_possible)

    yob_match = re.search(r"\b(19\d{2}|20\d{2})\b", expected_dob)
    if not yob_match:
        return passwords

    yob = yob_match.group(1)
    clean_name = re.sub(r"[^A-Za-z]", "", expected_name).upper()
    if clean_name:
        pwd = clean_name[:4] + yob
        if pwd not in passwords:
            passwords.append(pwd)

    no_title = re.sub(
        r"\b(mr|ms|mrs|shri|smt|dr|master|miss)\b\.?",
        "",
        expected_name,
        flags=re.IGNORECASE,
    ).strip()
    words = [w for w in re.sub(r"[^A-Za-z\s]", "", no_title).upper().split() if w]
    if words:
        first_name = words[0]
        if len(first_name) >= 4:
            pwd_fn = first_name[:4] + yob
            if pwd_fn not in passwords:
                passwords.append(pwd_fn)
        else:
            pwd_short = first_name + yob
            if pwd_short not in passwords:
                passwords.append(pwd_short)
            pwd_comb = "".join(words)[:4] + yob
            if pwd_comb not in passwords:
                passwords.append(pwd_comb)

    return passwords


def signed_by_uidai(
    pdf_bytes: bytes,
    passwords: list[str],
    has_manual_password: bool = False,
) -> bool:
    """Return True if the PDF carries a digital signature from UIDAI or a trusted Indian govt CA."""
    try:
        r = PdfFileReader(io.BytesIO(pdf_bytes))
    except Exception:
        raise HTTPException(
            status_code=400,
            detail="The uploaded file is corrupt or not a valid PDF document. Please upload a genuine e-Aadhaar PDF.",
        )

    if r.encrypted:
        if not passwords:
            raise HTTPException(
                status_code=400,
                detail={
                    "code": "PASSWORD_REQUIRED",
                    "message": (
                        "This e-Aadhaar PDF is password-protected. "
                        "Please enter your Name and Date of Birth in the registration form "
                        "or provide your PDF password so the document can be unlocked."
                    ),
                },
            )
        decrypted = False
        for pwd in passwords:
            try:
                res = r.decrypt(pwd)
                if getattr(res, "status", None) and res.status.name != "FAILED":
                    decrypted = True
                    break
                if res is None or (getattr(res, "status", None) is None and res):
                    decrypted = True
                    break
            except Exception:
                continue
        if not decrypted:
            raise password_required_error(passwords, has_manual_password)

    try:
        for sig in r.embedded_signatures:
            cert = sig.signer_cert
            subject = cert.subject.human_friendly.lower()
            if any(d in subject for d in UIDAI_DOMAINS) or any(o in subject for o in UIDAI_ORGS):
                return True

            dump = cert.dump().lower()
            if any(d.encode() in dump for d in UIDAI_DOMAINS) or any(o.encode() in dump for o in UIDAI_ORGS):
                return True
    except Exception as e:
        if "Authentication failed" in str(e) or "PdfKeyNotAvailable" in type(e).__name__:
            raise password_required_error(passwords, has_manual_password)
        raise

    return False


def open_pdf_document(
    pdf_input: str | bytes,
    passwords: list[str],
    has_manual_password: bool = False,
) -> pdfium.PdfDocument:
    """Open a PDF document. If password-protected, unlocks using candidate passwords."""
    try:
        doc = pdfium.PdfDocument(pdf_input)
        if len(doc) > 0:
            _ = doc[0]
            return doc
        doc.close()
    except Exception:
        pass

    for pwd in passwords:
        try:
            doc = pdfium.PdfDocument(pdf_input, password=pwd)
            if len(doc) > 0:
                _ = doc[0]
                return doc
            doc.close()
        except Exception:
            continue

    raise password_required_error(passwords, has_manual_password)

