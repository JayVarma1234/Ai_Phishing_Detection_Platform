"""Request and response shapes."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_serializer, field_validator

from .entities import as_utc


class UtcModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    @field_serializer("created_at", check_fields=False)
    def _as_utc(self, value: datetime) -> str:
        return as_utc(value).isoformat()


class RegisterIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    email: EmailStr
    password: str = Field(min_length=8, max_length=72)

    @field_validator("name")
    @classmethod
    def strip_name(cls, value: str) -> str:
        value = value.strip()
        if len(value) < 2:
            raise ValueError("Name is too short")
        return value

    @field_validator("password")
    @classmethod
    def strong_password(cls, value: str) -> str:
        if len(value.encode()) > 72:
            raise ValueError("Password is too long")
        if not any(c.isalpha() for c in value) or not any(c.isdigit() for c in value):
            raise ValueError("Password needs at least one letter and one number")
        return value


class LoginIn(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class UserOut(UtcModel):
    id: int
    name: str
    email: str
    role: str
    is_active: bool
    created_at: datetime


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class UrlScanIn(BaseModel):
    url: str = Field(min_length=1, max_length=2048)


class EmailScanIn(BaseModel):
    sender: str = Field(default="", max_length=320)
    subject: str = Field(default="", max_length=500)
    body: str = Field(min_length=1, max_length=20000)


class ScanOut(UtcModel):
    id: int
    scan_type: str
    content: str
    result: dict
    risk_level: str
    score: int
    created_at: datetime


class ScanPage(BaseModel):
    items: list[ScanOut]
    total: int
    page: int
    page_size: int


class ReportIn(BaseModel):
    report_type: Literal["summary", "scan"]
    scan_id: int | None = None


class ReportOut(UtcModel):
    id: int
    report_type: str
    title: str
    details: dict
    created_at: datetime


class UserUpdateIn(BaseModel):
    is_active: bool | None = None
    role: Literal["user", "admin"] | None = None
