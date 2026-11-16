"""Translate PDP decisions (scope + obligations) into SQL predicates.

This is where object-level authorization lives: the predicate is part of the
same statement that reads/modifies the row (no check-then-act race), e.g.
``WHERE id = :id AND owner_id = :subject_id``.
"""
from __future__ import annotations

from sqlalchemy import ColumnElement, and_, case, false, select, true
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

    * object does not exist                 → 404 + resource.not_found
    * exists but outside visibility scope    → 404 + authz.idor_attempt
    * visible but excluded by an obligation  → 403 + authz.sod_violation
    * visible, allowed, wrong state          → 409

    SEC-04: for a caller who CANNOT see the object, "missing" and "foreign" are made
    indistinguishable not only in the response but in the work performed: both run
    exactly ONE classification query (a single round-trip that evaluates the
    visibility predicate server-side) and write exactly ONE audit event. Obligation
    and state details are only evaluated — and only revealed — for visible objects.
    """
    action = meta.auth.decision.action if meta.auth else None
    obl = and_(*obligations) if obligations else true()
    row = db.execute(
        select(case((visibility, True), else_=False).label("visible"),
               case((and_(visibility, obl), True), else_=False).label("obligations_ok"))
        .select_from(model).where(model.id == obj_id)
    ).first()
    if row is None or not row.visible:
        meta.audit_best_effort("authz.idor_attempt" if row is not None else "resource.not_found", "denied",
                               action=action, resource_id=str(obj_id),
                               reason="object_outside_scope" if row is not None else "no_such_object")
        return ServiceError(404, "Recurso no encontrado")
    if not row.obligations_ok:
        meta.audit_best_effort("authz.sod_violation", "denied", action=action, resource_id=str(obj_id),
                               reason="obligation_violated")
        return ServiceError(403, sod_message)
    if state_pred is not None:
        return ServiceError(409, "El recurso no está en un estado que permita esta operación")
    return ServiceError(404, "Recurso no encontrado")
