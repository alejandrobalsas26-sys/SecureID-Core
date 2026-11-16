import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.api.deps import authed_meta
from app.db.session import get_db
from app.schemas.business import ExpenseIn, ExpenseOut, ExpenseUpdateIn, ReviewIn
from app.services import expense_service
from app.services.context import RequestMeta

router = APIRouter(prefix="/api/v1/expenses", tags=["expenses"])


@router.post("", name="expenses:create", status_code=201, response_model=ExpenseOut,
             summary="manager, employee · own · ABAC-01")
def create(body: ExpenseIn, db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    return expense_service.create(db, meta, body)


@router.get("", name="expenses:list", summary="employee: own · manager: dept · auditor: any")
def list_(response: Response, status: Literal["submitted", "approved", "rejected"] | None = None,
          limit: int = Query(20, ge=1, le=100), offset: int = Query(0, ge=0, le=100_000),
          db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    rows, total = expense_service.list_(db, meta, status, limit, offset)
    return {"total": total, "limit": limit, "offset": offset,
            "items": [ExpenseOut.model_validate(r) for r in rows]}


@router.get("/{expense_id}", name="expenses:get", response_model=ExpenseOut,
            summary="employee: own · manager: dept · auditor: any")
def get(expense_id: uuid.UUID, db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    return expense_service.get(db, meta, expense_id)


@router.patch("/{expense_id}", name="expenses:update", response_model=ExpenseOut,
              summary="manager, employee · own · status=submitted · ABAC-01")
def update(expense_id: uuid.UUID, body: ExpenseUpdateIn, db: Session = Depends(get_db),
           meta: RequestMeta = Depends(authed_meta)):
    return expense_service.update_(db, meta, expense_id, body)


@router.delete("/{expense_id}", name="expenses:delete", status_code=204,
               summary="manager, employee · own · status=submitted · ABAC-01")
def delete(expense_id: uuid.UUID, db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    expense_service.delete_(db, meta, expense_id)
    return Response(status_code=204)


@router.post("/{expense_id}/approve", name="expenses:approve", response_model=ExpenseOut,
             summary="manager · dept ¬own · ABAC-01")
def approve(expense_id: uuid.UUID, body: ReviewIn | None = None, db: Session = Depends(get_db),
            meta: RequestMeta = Depends(authed_meta)):
    return expense_service.review(db, meta, expense_id, True, body.comment if body else None)


@router.post("/{expense_id}/reject", name="expenses:reject", response_model=ExpenseOut,
             summary="manager · dept ¬own · ABAC-01")
def reject(expense_id: uuid.UUID, body: ReviewIn | None = None, db: Session = Depends(get_db),
           meta: RequestMeta = Depends(authed_meta)):
    return expense_service.review(db, meta, expense_id, False, body.comment if body else None)
