"""Administración de usuarios (sólo rol admin)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Request, status
from sqlalchemy import func, select, update

from app.api.deps import DbSession, Principal, require
from app.core.audit import audit
from app.core.errors import Conflict, NotFound, Unprocessable
from app.core.permissions import Perm
from app.core.security import hash_password, validate_password_policy
from app.core.utils import now
from app.db.models import DbConnection, RefreshToken, Role, User
from app.schemas.api import Page, UserCreate, UserOut, UserUpdate

router = APIRouter(prefix="/users", tags=["Usuarios (admin)"])
Admin = Annotated[Principal, Depends(require(Perm.USERS_MANAGE))]
UserId = Annotated[str, Path(pattern=r"^[0-9a-f]{32}$", description="ID del usuario")]


def _get(db, user_id: str) -> User:
    user = db.get(User, user_id)
    if not user:
        raise NotFound("Usuario no encontrado")
    return user


@router.get("", response_model=Page[UserOut], summary="Listar usuarios",
            description="Lista paginada. Filtros opcionales por rol y estado. Orden por fecha de creación.")
def list_users(db: DbSession, _: Admin,
               role: Role | None = None, is_active: bool | None = None,
               limit: Annotated[int, Query(ge=1, le=200)] = 50,
               offset: Annotated[int, Query(ge=0, le=100_000)] = 0) -> Page[UserOut]:
    q = select(User)
    if role:
        q = q.where(User.role == role.value)
    if is_active is not None:
        q = q.where(User.is_active == is_active)
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    items = db.scalars(q.order_by(User.created_at).limit(limit).offset(offset)).all()
    return Page[UserOut](items=[UserOut.model_validate(u) for u in items], total=total, limit=limit, offset=offset)


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED, summary="Crear usuario",
             description="Crea un usuario aplicando la política de contraseñas. El username es único.",
             responses={409: {"description": "Username ya existe"}, 422: {"description": "Política no cumplida"}})
def create_user(body: UserCreate, request: Request, db: DbSession, admin: Admin) -> UserOut:
    pwd = body.password.get_secret_value()
    errors = validate_password_policy(pwd, body.username)
    if errors:
        raise Unprocessable("La contraseña no cumple la política", extra={"errors": errors})
    if db.scalar(select(User.id).where(func.lower(User.username) == body.username.lower())):
        raise Conflict("El nombre de usuario ya existe")
    user = User(username=body.username, email=body.email, password_hash=hash_password(pwd), role=body.role.value)
    db.add(user)
    db.flush()
    audit(request, "user.create", "success", actor_id=admin.id, actor_type=admin.auth_type,
          resource=f"user:{user.id}", details={"role": user.role})
    return UserOut.model_validate(user)


@router.get("/{user_id}", response_model=UserOut, summary="Obtener usuario")
def get_user(user_id: UserId, db: DbSession, _: Admin) -> UserOut:
    return UserOut.model_validate(_get(db, user_id))


@router.patch("/{user_id}", response_model=UserOut, summary="Actualizar usuario",
              description=("Actualiza email, rol, estado o contraseña. Un admin no puede quitarse a sí mismo el rol "
                           "admin ni desactivarse. Cambiar contraseña o desactivar revoca las sesiones del usuario."))
def update_user(user_id: UserId, body: UserUpdate, request: Request, db: DbSession, admin: Admin) -> UserOut:
    user = _get(db, user_id)
    changes = body.model_dump(exclude_unset=True)
    if user.id == admin.id and (changes.get("role") not in (None, Role.admin) or changes.get("is_active") is False):
        raise Unprocessable("No puede degradar ni desactivar su propia cuenta")
    revoke = False
    if "email" in changes:
        user.email = body.email
    if body.role is not None:
        user.role = body.role.value
    if body.is_active is not None:
        user.is_active = body.is_active
        revoke |= not body.is_active
    if body.password is not None:
        pwd = body.password.get_secret_value()
        errors = validate_password_policy(pwd, user.username)
        if errors:
            raise Unprocessable("La contraseña no cumple la política", extra={"errors": errors})
        user.password_hash = hash_password(pwd)
        user.password_changed_at = now()
        user.failed_logins, user.locked_until = 0, None
        revoke = True
    if revoke:
        user.token_version += 1
        db.execute(update(RefreshToken).where(RefreshToken.user_id == user.id,
                                              RefreshToken.revoked_at.is_(None)).values(revoked_at=now()))
    audit(request, "user.update", "success", actor_id=admin.id, actor_type=admin.auth_type,
          resource=f"user:{user.id}", details={"fields": sorted(k for k in changes if k != "password")
                                               + (["password"] if "password" in changes else [])})
    db.flush()
    return UserOut.model_validate(user)


@router.delete("/{user_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Eliminar usuario",
               description="Elimina el usuario. Falla con 409 si es propietario de conexiones (reasígnelas antes).",
               responses={409: {"description": "El usuario posee conexiones"}})
def delete_user(user_id: UserId, request: Request, db: DbSession, admin: Admin) -> None:
    user = _get(db, user_id)
    if user.id == admin.id:
        raise Unprocessable("No puede eliminar su propia cuenta")
    if db.scalar(select(func.count()).where(DbConnection.owner_id == user.id)):
        raise Conflict("El usuario es propietario de conexiones; reasígnelas o elimínelas primero")
    db.delete(user)
    audit(request, "user.delete", "success", actor_id=admin.id, actor_type=admin.auth_type,
          resource=f"user:{user_id}")
