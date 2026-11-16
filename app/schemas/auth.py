import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field, field_validator

from app.schemas.common import StrictModel


class RegisterIn(StrictModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()


class LoginIn(StrictModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()


class MfaVerifyIn(StrictModel):
    mfa_token: str = Field(min_length=20, max_length=4096)
    code: str = Field(pattern=r"^\d{6}$")


class MfaConfirmIn(StrictModel):
    code: str = Field(pattern=r"^\d{6}$")


class ResetRequestIn(StrictModel):
    email: EmailStr

    @field_validator("email")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()


class ResetConfirmIn(StrictModel):
    token: str = Field(min_length=20, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


class PasswordChangeIn(StrictModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class MfaChallengeOut(BaseModel):
    mfa_required: bool = True
    mfa_token: str
    expires_in: int


class MfaEnrollOut(BaseModel):
    secret: str
    otpauth_uri: str
    detail: str = "Escanee el URI en su app TOTP y confirme con /api/v1/auth/mfa/confirm"


class UserOut(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    role: str
    department_id: uuid.UUID | None
    is_active: bool
    mfa_enabled: bool
    created_at: datetime

    model_config = {"from_attributes": True}


class AdminUserOut(UserOut):
    failed_login_count: int
    locked_until: datetime | None


class ProfileUpdateIn(StrictModel):
    full_name: str = Field(min_length=2, max_length=120)
