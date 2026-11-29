"""Email eligibility check endpoint."""

from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, EmailStr

router = APIRouter(prefix="/emails", tags=["emails"])


class EmailIn(BaseModel):
    email: EmailStr
    id_token: str | None = None


@router.post("/check")
def check_email(body: EmailIn):
    """Dummy eligibility endpoint — replace with Firebase token verification & eligibility lookup."""
    return {"exists": True}

