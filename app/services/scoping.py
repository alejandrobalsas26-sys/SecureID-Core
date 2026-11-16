"""Translate PDP decisions (scope + obligations) into SQL predicates.

This is where object-level authorization lives: the predicate is part of the
same statement that reads/modifies the row (no check-then-act race), e.g.
``WHERE id = :id AND owner_id = :subject_id``.
"""
from __future__ import annotations

from sqlalchemy import ColumnElement, false, select, true
from sqlalchemy.orm import Session

from app.core.errors import ServiceError
from app.middleware.pep import AuthContext
from app.models.expense import Expense
from app.models.user import User
from app.policies.model import Obligation, Scope
from app.services.context import RequestMeta


def expense_visibility(auth: AuthContext) -> ColumnElement[bool]:
    s, d = auth.subject, auth.decision
    if d.scope is Scope.ANY:
        return true()
    if d.scope is Scope.OWN:
        return Expense.owner_id == s.id
    if d.scope is Scope.DEPARTMENT:
        return Expense.department_id == s.department_id if s.department_id else false()
    return false()  # unknown / self scope never grants expense rows


def expense_obligations(auth: AuthContext) -> list[ColumnElement[bool]]:
    preds: list[ColumnElement[bool]] = []
    if Obligation.EXCLUDE_OWN in auth.decision.obligations:
        preds.append(Expense.owner_id != auth.subject.id)
    return preds


def user_visibility(auth: AuthContext) -> ColumnElement[bool]:
    return true() if auth.decision.scope is Scope.ANY else User.id == auth.subject.id


def user_obligations(auth: AuthContext) -> list[ColumnElement[bool]]:
    if Obligation.EXCLUDE_SELF in auth.decision.obligations:
        return [User.id != auth.subject.id]
    return []


def explain_miss(db: Session, meta: RequestMeta, model, obj_id, visibility, obligations, state_pred=None,
                 sod_message: str = "Operación no permitida por separación de funciones") -> ServiceError:
    """Classify a scoped statement that matched 0 rows, audit it, and return the error to raise.

    * object does not exist                 → 404
    * exists but outside visibility scope    → 404 + authz.idor_attempt (no existence leak)
    * visible but excluded by an obligation  → 403 + authz.sod_violation
    * visible, allowed, wrong state          → 409
    """
    exists = db.execute(select(model.id).where(model.id == obj_id)).first() is not None
    if not exists:
        return ServiceError(404, "Recurso no encontrado")
    visible = db.execute(select(model.id).where(model.id == obj_id, visibility)).first() is not None
    if not visible:
        meta.audit("authz.idor_attempt", "denied", action=meta.auth.decision.action if meta.auth else None,
                   resource_id=str(obj_id), reason="object_outside_scope")
        return ServiceError(404, "Recurso no encontrado")
    if obligations:
        ok = db.execute(select(model.id).where(model.id == obj_id, visibility, *obligations)).first() is not None
        if not ok:
            meta.audit("authz.sod_violation", "denied", action=meta.auth.decision.action if meta.auth else None,
                       resource_id=str(obj_id), reason="obligation_violated")
            return ServiceError(403, sod_message)
    if state_pred is not None:
        return ServiceError(409, "El recurso no está en un estado que permita esta operación")
    return ServiceError(404, "Recurso no encontrado")
