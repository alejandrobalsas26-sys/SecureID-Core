from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from app.api.deps import authed_meta
from app.db.session import get_db
from app.schemas.auth import PasswordChangeIn, ProfileUpdateIn, UserOut
from app.schemas.business import DepartmentOut
from app.services import auth_service, user_service
from app.services.context import RequestMeta

router = APIRouter(prefix="/api/v1", tags=["self-service"])


@router.get("/users/me", name="users:me", response_model=UserOut, summary="Todos los roles · scope self")
def me(db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    return user_service.get_self(db, meta)


@router.patch("/users/me", name="users:me_update", response_model=UserOut,
              summary="Todos los roles · solo full_name (extra=forbid)")
def me_update(body: ProfileUpdateIn, db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    return user_service.update_self(db, meta, body.full_name)


@router.post("/users/me/password", name="users:password_change", status_code=204,
             summary="Todos los roles · revoca todas las sesiones")
def password_change(body: PasswordChangeIn, db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    auth_service.change_password(db, meta, meta.auth.subject.id, body.current_password, body.new_password)
    return Response(status_code=204)


@router.get("/departments", name="departments:list", response_model=list[DepartmentOut],
            summary="Todos los roles")
def departments(db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    return user_service.list_departments(db)
