"""Profile self-service and identity administration."""
from __future__ import annotations

import uuid

from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ServiceError
from app.models.department import Department
from app.models.user import User
from app.schemas.business import AdminUserUpdateIn
from app.services.auth_service import revoke_all_sessions
from app.services.context import RequestMeta
from app.services.scoping import explain_miss, user_obligations, user_visibility


def get_self(db: Session, meta: RequestMeta) -> User:
    # scope=self: the only row reachable is the subject's own.
    return db.execute(select(User).where(User.id == meta.auth.subject.id)).scalar_one()


def update_self(db: Session, meta: RequestMeta, full_name: str) -> User:
    db.execute(update(User).where(User.id == meta.auth.subject.id).values(full_name=full_name))
    meta.audit("user.profile_updated", "success", action="profile:update")
    db.commit()
    return get_self(db, meta)


def admin_list(db: Session, meta: RequestMeta, role: str | None, limit: int, offset: int) -> tuple[list[User], int]:
    where = [user_visibility(meta.auth)]
    if role:
        where.append(User.role == role)
    total = db.execute(select(func.count()).select_from(User).where(*where)).scalar_one()
    rows = db.execute(select(User).where(*where).order_by(User.created_at, User.id).limit(limit).offset(offset)).scalars().all()
    return list(rows), int(total)


def admin_update(db: Session, meta: RequestMeta, user_id: uuid.UUID, data: AdminUserUpdateIn) -> User:
    values: dict = {}
    if data.role is not None:
        values["role"] = data.role
    if data.is_active is not None:
        values["is_active"] = data.is_active
    if data.clear_department:
        values["department_id"] = None
    elif data.department_id is not None:
        if db.get(Department, data.department_id) is None:
            raise ServiceError(422, "Departamento inexistente")
        values["department_id"] = data.department_id
    if not values:
        raise ServiceError(422, "Nada que actualizar")

    vis = user_visibility(meta.auth)
    obl = user_obligations(meta.auth)
    before = db.execute(select(User.role, User.is_active).where(User.id == user_id)).first()
    try:
        res = db.execute(update(User).where(User.id == user_id, vis, *obl).values(**values).returning(User.id)).first()
    except IntegrityError:
        db.rollback()
        raise ServiceError(422, "Valores inválidos") from None
    if res is None:
        db.rollback()
        raise explain_miss(db, meta, User, user_id, vis, obl,
                           sod_message="Un administrador no puede modificar su propia cuenta")
    if before and (("role" in values and values["role"] != before.role) or
                   ("is_active" in values and values["is_active"] != before.is_active)):
        revoke_all_sessions(db, user_id)  # privilege change takes effect immediately
    changes = {k: str(v) for k, v in values.items()}
    if before:
        changes["previous_role"] = before.role
    meta.audit("admin.user_updated", "success", action="user:update", resource_id=str(user_id), details=changes)
    db.commit()
    return db.get(User, user_id)


def _get_target(db: Session, meta: RequestMeta, user_id: uuid.UUID) -> User:
    vis = user_visibility(meta.auth)
    user = db.execute(select(User).where(User.id == user_id, vis)).scalar_one_or_none()
    if user is None:
        raise explain_miss(db, meta, User, user_id, vis, [])
    return user


def admin_revoke_sessions(db: Session, meta: RequestMeta, user_id: uuid.UUID) -> None:
    _get_target(db, meta, user_id)
    revoke_all_sessions(db, user_id)
    db.commit()  # incident response is never blocked by the audit writer
    meta.audit_best_effort("admin.sessions_revoked", "success", action="user:revoke_sessions",
                           resource_id=str(user_id))


def admin_unlock(db: Session, meta: RequestMeta, user_id: uuid.UUID) -> None:
    _get_target(db, meta, user_id)
    db.execute(update(User).where(User.id == user_id).values(locked_until=None, failed_login_count=0))
    meta.audit("admin.user_unlocked", "success", action="user:unlock", resource_id=str(user_id))
    db.commit()


def list_departments(db: Session) -> list[Department]:
    return list(db.execute(select(Department).order_by(Department.name)).scalars().all())


def create_department(db: Session, meta: RequestMeta, name: str) -> Department:
    dep = Department(name=name)
    db.add(dep)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ServiceError(409, "El departamento ya existe") from None
    meta.audit("admin.department_created", "success", action="department:create", resource_id=str(dep.id))
    db.commit()
    return dep
