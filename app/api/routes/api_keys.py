"""Gestión de API keys propias (requiere sesión JWT)."""
from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Request, status
from sqlalchemy import func, select

from app.api.deps import DbSession, Principal, require, require_jwt
from app.core.audit import audit
from app.core.errors import Conflict, NotFound, Unprocessable
from app.core.permissions import Perm, permissions_for_role
from app.core.security import generate_api_key
from app.core.utils import now
from app.db.models import ApiKey
from app.schemas.api import ApiKeyCreate, ApiKeyCreated, ApiKeyOut

router = APIRouter(prefix="/api-keys", tags=["API Keys"])
MAX_KEYS_PER_USER = 20
KeyId = Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")]


def _owner(principal: Principal = Depends(require(Perm.API_KEYS_MANAGE))) -> Principal:
    return require_jwt(principal)


Owner = Annotated[Principal, Depends(_owner)]


@router.get("", response_model=list[ApiKeyOut], summary="Listar mis API keys",
            description="Lista las API keys del usuario autenticado. Nunca devuelve el secreto.")
def list_keys(db: DbSession, principal: Owner) -> list[ApiKeyOut]:
    keys = db.scalars(select(ApiKey).where(ApiKey.user_id == principal.id).order_by(ApiKey.created_at)).all()
    return [ApiKeyOut.model_validate(k) for k in keys]


@router.post(
    "", response_model=ApiKeyCreated, status_code=status.HTTP_201_CREATED, summary="Crear API key",
    description=(
        "Genera una API key con scopes limitados (`connections:read`, `metadata:read`, `query:execute`) y "
        "expiración obligatoria (1–365 días). El valor completo **se devuelve una única vez**; en el servidor "
        "sólo se almacena un HMAC-SHA256. Los permisos efectivos son la intersección entre los scopes de la "
        "key y los permisos vigentes del rol del propietario."
    ),
)
def create_key(body: ApiKeyCreate, request: Request, db: DbSession, principal: Owner) -> ApiKeyCreated:
    allowed = permissions_for_role(principal.user.role)
    if any(s not in allowed for s in body.scopes):
        raise Unprocessable("No puede delegar permisos que su rol no posee")
    count = db.scalar(select(func.count()).where(ApiKey.user_id == principal.id, ApiKey.revoked_at.is_(None))) or 0
    if count >= MAX_KEYS_PER_USER:
        raise Conflict(f"Máximo {MAX_KEYS_PER_USER} API keys activas por usuario")
    full, prefix, key_hash = generate_api_key()
    key = ApiKey(user_id=principal.id, name=body.name, prefix=prefix, key_hash=key_hash,
                 scopes=[s.value for s in body.scopes],
                 expires_at=now() + timedelta(days=body.expires_in_days or 90))
    db.add(key)
    db.flush()
    audit(request, "api_key.create", "success", actor_id=principal.id, actor_type="user",
          resource=f"api_key:{key.id}", details={"scopes": key.scopes})
    return ApiKeyCreated(**ApiKeyOut.model_validate(key).model_dump(), api_key=full)


@router.delete("/{key_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Revocar API key",
               description="Revoca inmediatamente una API key propia. Idempotente.")
def revoke_key(key_id: KeyId, request: Request, db: DbSession, principal: Owner) -> None:
    key = db.get(ApiKey, key_id)
    if key is None or key.user_id != principal.id:  # BOLA: sólo las propias
        raise NotFound("API key no encontrada")
    if key.revoked_at is None:
        key.revoked_at = now()
        audit(request, "api_key.revoke", "success", actor_id=principal.id, actor_type="user",
              resource=f"api_key:{key.id}")
