import uuid
from datetime import datetime
from decimal import Decimal
from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.common import StrictModel


class DepartmentOut(BaseModel):
    id: uuid.UUID
    name: str
    model_config = {"from_attributes": True}


class DepartmentIn(StrictModel):
    name: str = Field(min_length=2, max_length=100)


class ExpenseIn(StrictModel):
    description: str = Field(min_length=3, max_length=500)
    amount: Decimal = Field(gt=0, le=Decimal("1000000"), max_digits=12, decimal_places=2)


class ExpenseUpdateIn(StrictModel):
    description: str | None = Field(default=None, min_length=3, max_length=500)
    amount: Decimal | None = Field(default=None, gt=0, le=Decimal("1000000"), max_digits=12, decimal_places=2)


class ReviewIn(StrictModel):
    comment: str | None = Field(default=None, max_length=500)


class ExpenseOut(BaseModel):
    id: uuid.UUID
    owner_id: uuid.UUID
    department_id: uuid.UUID
    description: str
    amount: Decimal
    status: str
    review_comment: str | None
    reviewed_by: uuid.UUID | None
    reviewed_at: datetime | None
    created_at: datetime
    model_config = {"from_attributes": True}


class AdminUserUpdateIn(StrictModel):
    role: Literal["admin", "manager", "employee", "auditor"] | None = None
    department_id: uuid.UUID | None = None
    is_active: bool | None = None
    clear_department: bool = False


class AuditEventOut(BaseModel):
    id: int
    occurred_at: datetime
    event_type: str
    outcome: str
    actor_id: uuid.UUID | None
    actor_email: str | None
    actor_role: str | None
    source_ip: str | None
    method: str | None
    path: str | None
    action: str | None
    resource_id: str | None
    reason: str | None
    details: dict
    request_id: str | None
    row_hash: str
    model_config = {"from_attributes": True}


class ChainReportOut(BaseModel):
    valid: bool
    checked: int
    first_broken_id: int | None
    reason: str | None
    checkpoints_verified: int = 0
    anchors_verified: int = 0
    unanchored_tail: int = 0  # events newer than the last signed checkpoint (residual window)
    signing_key_id: str | None = None
    signing_public_key: str | None = None
