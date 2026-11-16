import uuid
from typing import Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.api.deps import authed_meta
from app.db.session import get_db
from app.schemas.auth import AdminUserOut
from app.schemas.business import AdminUserUpdateIn, DepartmentIn, DepartmentOut
from app.services import user_service
from app.services.context import RequestMeta

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])


@router.get("/users", name="admin:users_list", summary="admin · ABAC-02 · MFA-01")
def users_list(role: Literal["admin", "manager", "employee", "auditor"] | None = None,
               limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
               db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    rows, total = user_service.admin_list(db, meta, role, limit, offset)
    return {"total": total, "items": [AdminUserOut.model_validate(r) for r in rows]}


@router.patch("/users/{user_id}", name="admin:users_update", response_model=AdminUserOut,
              summary="admin · ¬self · ABAC-01 · ABAC-02 · MFA-01")
def users_update(user_id: uuid.UUID, body: AdminUserUpdateIn, db: Session = Depends(get_db),
                 meta: RequestMeta = Depends(authed_meta)):
    return user_service.admin_update(db, meta, user_id, body)


@router.post("/users/{user_id}/revoke-sessions", name="admin:users_revoke_sessions", status_code=204,
             summary="admin · ABAC-02 · MFA-01 (sin ABAC-01: respuesta a incidentes 24/7)")
def users_revoke(user_id: uuid.UUID, db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    user_service.admin_revoke_sessions(db, meta, user_id)
    return Response(status_code=204)


@router.post("/users/{user_id}/unlock", name="admin:users_unlock", status_code=204,
             summary="admin · ABAC-02 · MFA-01")
def users_unlock(user_id: uuid.UUID, db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    user_service.admin_unlock(db, meta, user_id)
    return Response(status_code=204)


@router.post("/departments", name="admin:departments_create", status_code=201, response_model=DepartmentOut,
             summary="admin · ABAC-01 · ABAC-02 · MFA-01")
def departments_create(body: DepartmentIn, db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    return user_service.create_department(db, meta, body.name)
