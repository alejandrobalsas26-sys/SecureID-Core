"""Expense claims. All reads/writes carry the ownership/department predicates
derived from the PDP decision (see scoping.py)."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from app.core.errors import ServiceError
from app.models.expense import Expense
from app.schemas.business import ExpenseIn, ExpenseUpdateIn
from app.services.context import RequestMeta
from app.services.scoping import expense_obligations, expense_visibility, explain_miss

SUBMITTED = Expense.status == "submitted"


def create(db: Session, meta: RequestMeta, data: ExpenseIn) -> Expense:
    s = meta.auth.subject
    if s.department_id is None:
        raise ServiceError(409, "Su cuenta no tiene departamento asignado")
    exp = Expense(owner_id=s.id, department_id=s.department_id, description=data.description, amount=data.amount)
    db.add(exp)
    db.flush()
    meta.audit("expense.created", "success", action="expense:create", resource_id=str(exp.id))
    db.commit()
    return exp


def list_(db: Session, meta: RequestMeta, status: str | None, limit: int, offset: int) -> tuple[list[Expense], int]:
    where = [expense_visibility(meta.auth)]
    if status:
        where.append(Expense.status == status)
    total = db.execute(select(func.count()).select_from(Expense).where(*where)).scalar_one()
    rows = db.execute(
        select(Expense).where(*where).order_by(Expense.created_at.desc(), Expense.id).limit(limit).offset(offset)
    ).scalars().all()
    return list(rows), int(total)


def get(db: Session, meta: RequestMeta, expense_id: uuid.UUID) -> Expense:
    vis = expense_visibility(meta.auth)
    exp = db.execute(select(Expense).where(Expense.id == expense_id, vis)).scalar_one_or_none()
    if exp is None:
        raise explain_miss(db, meta, Expense, expense_id, vis, [])
    return exp


def update_(db: Session, meta: RequestMeta, expense_id: uuid.UUID, data: ExpenseUpdateIn) -> Expense:
    values = data.model_dump(exclude_none=True)
    if not values:
        raise ServiceError(422, "Nada que actualizar")
    vis = expense_visibility(meta.auth)
    res = db.execute(
        update(Expense).where(Expense.id == expense_id, vis, SUBMITTED).values(**values).returning(Expense.id)
    ).first()
    if res is None:
        db.rollback()
        raise explain_miss(db, meta, Expense, expense_id, vis, [], state_pred=SUBMITTED)
    meta.audit("expense.updated", "success", action="expense:update", resource_id=str(expense_id),
               details={"fields": ",".join(sorted(values))})
    db.commit()
    return db.get(Expense, expense_id)


def delete_(db: Session, meta: RequestMeta, expense_id: uuid.UUID) -> None:
    vis = expense_visibility(meta.auth)
    res = db.execute(delete(Expense).where(Expense.id == expense_id, vis, SUBMITTED).returning(Expense.id)).first()
    if res is None:
        db.rollback()
        raise explain_miss(db, meta, Expense, expense_id, vis, [], state_pred=SUBMITTED)
    meta.audit("expense.deleted", "success", action="expense:delete", resource_id=str(expense_id))
    db.commit()


def review(db: Session, meta: RequestMeta, expense_id: uuid.UUID, approve: bool, comment: str | None) -> Expense:
    """UPDATE … WHERE id=:id AND department_id=:dept AND owner_id<>:uid AND status='submitted'."""
    s = meta.auth.subject
    vis = expense_visibility(meta.auth)
    obl = expense_obligations(meta.auth)
    res = db.execute(
        update(Expense)
        .where(Expense.id == expense_id, vis, *obl, SUBMITTED)
        .values(status="approved" if approve else "rejected", reviewed_by=s.id,
                reviewed_at=datetime.now(timezone.utc), review_comment=comment)
        .returning(Expense.id)
    ).first()
    if res is None:
        db.rollback()
        raise explain_miss(db, meta, Expense, expense_id, vis, obl, state_pred=SUBMITTED,
                           sod_message="No puede revisar sus propias solicitudes (separación de funciones)")
    meta.audit("expense.approved" if approve else "expense.rejected", "success", action="expense:review",
               resource_id=str(expense_id))
    db.commit()
    return db.get(Expense, expense_id)
