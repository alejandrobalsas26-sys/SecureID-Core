from fastapi import APIRouter, BackgroundTasks, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.api.deps import authed_meta, request_meta
from app.core.config import get_settings
from app.db.session import get_db
from app.schemas.auth import (
    LoginIn, MfaChallengeOut, MfaConfirmIn, MfaEnrollOut, MfaVerifyIn, RegisterIn,
    ResetConfirmIn, ResetRequestIn, TokenOut,
)
from app.services import auth_service
from app.services.auth_service import IssuedTokens
from app.services.context import RequestMeta
from app.services.mailer import send_mail

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _set_refresh_cookie(response: Response, tokens: IssuedTokens) -> None:
    s = get_settings()
    response.set_cookie(
        key=s.REFRESH_COOKIE_NAME,
        value=tokens.refresh_token,
        max_age=s.REFRESH_TOKEN_TTL_SECONDS,
        httponly=True,
        secure=s.COOKIE_SECURE,
        samesite=s.COOKIE_SAMESITE,
        path=s.REFRESH_COOKIE_PATH,
    )


def _clear_refresh_cookie(response: Response) -> None:
    s = get_settings()
    response.delete_cookie(s.REFRESH_COOKIE_NAME, path=s.REFRESH_COOKIE_PATH, httponly=True,
                           secure=s.COOKIE_SECURE, samesite=s.COOKIE_SAMESITE)


def _token_out(response: Response, tokens: IssuedTokens) -> TokenOut:
    _set_refresh_cookie(response, tokens)
    return TokenOut(access_token=tokens.access_token, expires_in=get_settings().ACCESS_TOKEN_TTL_SECONDS)


REGISTER_ACK = {"detail": "Solicitud recibida. Si los datos son válidos, la cuenta queda registrada y recibirá un correo."}


@router.post("/register", name="auth:register", status_code=status.HTTP_202_ACCEPTED,
             summary="Público · crea cuenta employee · respuesta uniforme (no enumera emails)")
def register(body: RegisterIn, background: BackgroundTasks, db: Session = Depends(get_db),
             meta: RequestMeta = Depends(request_meta)):
    out = auth_service.register(db, meta, body.email, body.full_name, body.password)
    if out.created:
        background.add_task(send_mail, out.email, "SecureID Core · Cuenta creada",
                            "Su cuenta fue creada con el rol employee. Un administrador asignará su departamento.")
    else:
        background.add_task(send_mail, out.email, "SecureID Core · Intento de registro",
                            "Alguien intentó registrar una cuenta con este correo, que ya está registrado. "
                            "Si fue usted, use 'Restablecer contraseña'. Si no, ignore este mensaje.")
    return REGISTER_ACK


@router.post("/login", name="auth:login", response_model=TokenOut | MfaChallengeOut,
             summary="Público · 5/min por IP y por email · lockout tras 5 fallos")
def login(body: LoginIn, response: Response, db: Session = Depends(get_db), meta: RequestMeta = Depends(request_meta)):
    result = auth_service.login(db, meta, body.email, body.password)
    if result.mfa_token:
        return MfaChallengeOut(mfa_token=result.mfa_token, expires_in=get_settings().MFA_CHALLENGE_TTL_SECONDS)
    return _token_out(response, result.tokens)


@router.post("/mfa/verify", name="auth:mfa_verify", response_model=TokenOut,
             summary="Público · segundo factor con mfa_token")
def mfa_verify(body: MfaVerifyIn, response: Response, db: Session = Depends(get_db),
               meta: RequestMeta = Depends(request_meta)):
    return _token_out(response, auth_service.verify_mfa(db, meta, body.mfa_token, body.code))


@router.post("/refresh", name="auth:refresh", response_model=TokenOut,
             summary="Público · usa cookie HttpOnly, rota el refresh token")
def refresh(request: Request, response: Response, db: Session = Depends(get_db),
            meta: RequestMeta = Depends(request_meta)):
    token = request.cookies.get(get_settings().REFRESH_COOKIE_NAME)
    return _token_out(response, auth_service.refresh(db, meta, token))


@router.post("/logout", name="auth:logout", status_code=204, summary="Público · revoca la familia del refresh")
def logout(request: Request, db: Session = Depends(get_db), meta: RequestMeta = Depends(request_meta)):
    auth_service.logout(db, meta, request.cookies.get(get_settings().REFRESH_COOKIE_NAME))
    resp = Response(status_code=204)
    _clear_refresh_cookie(resp)
    return resp


@router.post("/logout-all", name="auth:logout_all", status_code=204,
             summary="Todos los roles · revoca todas las sesiones propias")
def logout_all(db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    auth_service.revoke_all_sessions(db, meta.auth.subject.id)
    db.commit()  # revocation is never blocked by the audit writer
    meta.audit_best_effort("auth.logout_all", "success", action="session:revoke")
    resp = Response(status_code=204)
    _clear_refresh_cookie(resp)
    return resp


@router.post("/reset-password", name="auth:reset_request", status_code=status.HTTP_202_ACCEPTED,
             summary="Público · siempre 202 · 5/min por IP y por email")
def reset_request(body: ResetRequestIn, background: BackgroundTasks, db: Session = Depends(get_db),
                  meta: RequestMeta = Depends(request_meta)):
    mail = auth_service.request_password_reset(db, meta, body.email)
    if mail:
        background.add_task(send_mail, mail[0], "SecureID Core · Restablecer contraseña", mail[1])
    return {"detail": "Si la cuenta existe, se enviaron instrucciones al correo registrado"}


@router.post("/reset-password/confirm", name="auth:reset_confirm", status_code=204,
             summary="Público · token de un solo uso (15 min)")
def reset_confirm(body: ResetConfirmIn, db: Session = Depends(get_db), meta: RequestMeta = Depends(request_meta)):
    auth_service.confirm_password_reset(db, meta, body.token, body.new_password)
    return Response(status_code=204)


@router.post("/mfa/enroll", name="auth:mfa_enroll", response_model=MfaEnrollOut,
             summary="Todos los roles · inicia enrolamiento TOTP")
def mfa_enroll(db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    secret, uri = auth_service.mfa_enroll(db, meta, meta.auth.subject.id)
    return MfaEnrollOut(secret=secret, otpauth_uri=uri)


@router.post("/mfa/confirm", name="auth:mfa_confirm", status_code=204,
             summary="Todos los roles · confirma TOTP y activa MFA")
def mfa_confirm(body: MfaConfirmIn, db: Session = Depends(get_db), meta: RequestMeta = Depends(authed_meta)):
    auth_service.mfa_confirm(db, meta, meta.auth.subject.id, body.code)
    return Response(status_code=204)
