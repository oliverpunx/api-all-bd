"""Autenticación: login, refresh con rotación, logout, perfil y cambio de contraseña."""
from __future__ import annotations

import uuid
from datetime import timedelta

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy import select, update

from app.api.deps import CurrentPrincipal, DbSession, Principal, enforce_rate_limit, require_jwt
from app.core.audit import audit
from app.core.config import get_settings
from app.core.errors import Unauthorized, Unprocessable
from app.core.security import (
    create_access_token,
    generate_refresh_token,
    hash_password,
    keyed_hash,
    password_needs_rehash,
    validate_password_policy,
    verify_password,
)
from app.core.utils import as_aware, client_ip, now
from app.db.models import RefreshToken, User
from app.schemas.api import ChangePasswordRequest, LoginRequest, MeOut, RefreshRequest, TokenResponse

router = APIRouter(prefix="/auth", tags=["Autenticación"])

GENERIC_LOGIN_ERROR = "Usuario o contraseña incorrectos"


def _issue_tokens(db, user: User, family_id: str | None = None) -> TokenResponse:
    s = get_settings()
    access, ttl = create_access_token(user.id, user.role, {"ver": user.token_version})
    refresh = generate_refresh_token()
    db.add(RefreshToken(
        user_id=user.id,
        token_hash=keyed_hash(refresh),
        family_id=family_id or uuid.uuid4().hex,
        expires_at=now() + timedelta(seconds=s.refresh_token_ttl_seconds),
    ))
    return TokenResponse(access_token=access, expires_in=ttl, refresh_token=refresh,
                         refresh_expires_in=s.refresh_token_ttl_seconds)


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Iniciar sesión",
    description=(
        "Valida usuario y contraseña y devuelve un **access token JWT** de vida corta y un **refresh token** "
        "opaco y rotativo. Protegido con rate limiting por IP y por usuario, y bloqueo temporal de cuenta "
        "tras intentos fallidos consecutivos. El mensaje de error es siempre genérico para evitar enumeración "
        "de usuarios."
    ),
    responses={401: {"description": "Credenciales inválidas"}, 429: {"description": "Demasiados intentos"}},
)
def login(body: LoginRequest, request: Request, db: DbSession) -> TokenResponse:
    s = get_settings()
    ip = client_ip(request)
    enforce_rate_limit(f"login-ip:{ip}", s.rate_limit_login_per_minute * 4)
    enforce_rate_limit(f"login-user:{body.username.lower()}", s.rate_limit_login_per_minute)

    user = db.scalar(select(User).where(User.username == body.username))
    password = body.password.get_secret_value()
    # verify_password siempre ejecuta Argon2 (incluso si el usuario no existe): tiempo constante
    valid = verify_password(password, user.password_hash if user else None)

    if user is None:
        audit(request, "auth.login", "failure", details={"reason": "unknown_user"})
        raise Unauthorized(GENERIC_LOGIN_ERROR)

    locked = as_aware(user.locked_until)
    if locked and locked > now():
        audit(request, "auth.login", "denied", actor_id=user.id, actor_type="user", details={"reason": "locked"})
        raise Unauthorized(GENERIC_LOGIN_ERROR)

    if not valid or not user.is_active:
        # Incremento atómico en la BD: intentos concurrentes no se pisan entre sí
        db.execute(update(User).where(User.id == user.id).values(failed_logins=User.failed_logins + 1))
        db.flush()
        db.refresh(user)
        if user.failed_logins >= s.max_failed_logins:
            user.locked_until = now() + timedelta(seconds=s.lockout_seconds)
            user.failed_logins = 0
            audit(request, "auth.lockout", "denied", actor_id=user.id, actor_type="user")
        db.commit()
        audit(request, "auth.login", "failure", actor_id=user.id, actor_type="user",
              details={"reason": "inactive" if valid else "bad_password"})
        raise Unauthorized(GENERIC_LOGIN_ERROR)

    user.failed_logins = 0
    user.locked_until = None
    if password_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    tokens = _issue_tokens(db, user)
    audit(request, "auth.login", "success", actor_id=user.id, actor_type="user")
    return tokens


@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Renovar tokens",
    description=(
        "Intercambia un refresh token válido por un nuevo par de tokens. El refresh token usado queda revocado "
        "(**rotación**). Si se presenta un refresh token ya utilizado, se asume robo y se revoca toda la "
        "familia de tokens de esa sesión (**detección de reutilización**)."
    ),
    responses={401: {"description": "Refresh token inválido, expirado o reutilizado"}},
)
def refresh(body: RefreshRequest, request: Request, db: DbSession) -> TokenResponse:
    enforce_rate_limit(f"refresh-ip:{client_ip(request)}", get_settings().rate_limit_login_per_minute * 4)
    token_hash = keyed_hash(body.refresh_token.get_secret_value())
    rt = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    if rt is None:
        audit(request, "auth.refresh", "failure", details={"reason": "unknown"})
        raise Unauthorized("Refresh token inválido")
    if rt.revoked_at is not None:
        db.execute(update(RefreshToken).where(RefreshToken.family_id == rt.family_id,
                                              RefreshToken.revoked_at.is_(None)).values(revoked_at=now()))
        db.commit()
        audit(request, "auth.refresh_reuse", "denied", actor_id=rt.user_id, actor_type="user",
              details={"family_id": rt.family_id})
        raise Unauthorized("Refresh token inválido")
    if as_aware(rt.expires_at) <= now() or not rt.user.is_active:
        raise Unauthorized("Refresh token inválido")
    # Revocación atómica: si dos peticiones concurrentes usan el mismo token, sólo una gana
    res = db.execute(update(RefreshToken).where(RefreshToken.id == rt.id, RefreshToken.revoked_at.is_(None))
                     .values(revoked_at=now()))
    if res.rowcount != 1:
        raise Unauthorized("Refresh token inválido")
    db.refresh(rt)
    tokens = _issue_tokens(db, rt.user, family_id=rt.family_id)
    db.flush()
    new = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == keyed_hash(tokens.refresh_token)))
    rt.replaced_by = new.id if new else None
    audit(request, "auth.refresh", "success", actor_id=rt.user_id, actor_type="user")
    return tokens


@router.post(
    "/logout",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Cerrar sesión",
    description="Revoca el refresh token indicado y toda su familia. Siempre responde 204 (idempotente).",
)
def logout(body: RefreshRequest, request: Request, db: DbSession) -> None:
    rt = db.scalar(select(RefreshToken).where(
        RefreshToken.token_hash == keyed_hash(body.refresh_token.get_secret_value())))
    if rt:
        db.execute(update(RefreshToken).where(RefreshToken.family_id == rt.family_id,
                                              RefreshToken.revoked_at.is_(None)).values(revoked_at=now()))
        audit(request, "auth.logout", "success", actor_id=rt.user_id, actor_type="user")


@router.get("/me", response_model=MeOut, summary="Perfil del usuario autenticado",
            description="Devuelve el usuario actual, su rol y los permisos efectivos de la credencial usada.")
def me(principal: CurrentPrincipal) -> MeOut:
    u = principal.user
    return MeOut(id=u.id, username=u.username, email=u.email, role=u.role, is_active=u.is_active,
                 created_at=u.created_at, permissions=sorted(p.value for p in principal.permissions),
                 auth_type=principal.auth_type)


@router.post(
    "/change-password",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Cambiar contraseña",
    description=(
        "Requiere JWT (no API key) y la contraseña actual. Aplica la política de contraseñas, revoca todos los "
        "refresh tokens e invalida los access tokens emitidos antes del cambio."
    ),
)
def change_password(body: ChangePasswordRequest, request: Request, db: DbSession,
                    principal: Principal = Depends(require_jwt)) -> None:
    enforce_rate_limit(f"chpwd:{principal.id}", get_settings().rate_limit_login_per_minute)
    user = db.get(User, principal.id)
    assert user is not None
    if not verify_password(body.current_password.get_secret_value(), user.password_hash):
        audit(request, "auth.change_password", "failure", actor_id=user.id, actor_type="user")
        raise Unauthorized("Contraseña actual incorrecta")
    new = body.new_password.get_secret_value()
    errors = validate_password_policy(new, user.username)
    if verify_password(new, user.password_hash):
        errors.append("La nueva contraseña debe ser distinta de la actual")
    if errors:
        raise Unprocessable("La contraseña no cumple la política", extra={"errors": errors})
    user.password_hash = hash_password(new)
    user.password_changed_at = now()
    user.token_version += 1
    db.execute(update(RefreshToken).where(RefreshToken.user_id == user.id,
                                          RefreshToken.revoked_at.is_(None)).values(revoked_at=now()))
    audit(request, "auth.change_password", "success", actor_id=user.id, actor_type="user")
