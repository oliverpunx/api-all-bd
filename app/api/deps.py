"""Dependencias de autenticación, autorización y rate limiting."""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Annotated

from fastapi import Depends, Request, Security
from fastapi.security import APIKeyHeader, HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.audit import audit
from app.core.config import get_settings
from app.core.errors import Forbidden, NotFound, TooManyRequests, Unauthorized
from app.core.permissions import API_KEY_ALLOWED_SCOPES, Perm, permissions_for_role
from app.core.rate_limit import concurrency, limiter
from app.core.security import (
    TokenError,
    constant_time_equals,
    decode_access_token,
    keyed_hash,
    parse_api_key,
)
from app.core.utils import as_aware, client_ip, now
from app.db.models import ApiKey, ConnectionGrant, DbConnection, Role, User
from app.db.session import get_db

DbSession = Annotated[Session, Depends(get_db)]

bearer_scheme = HTTPBearer(auto_error=False, description="JWT de acceso obtenido en /auth/login")
api_key_scheme = APIKeyHeader(name="X-API-Key", auto_error=False, description="API key 'dbg_<prefijo>_<secreto>'")


@dataclass(frozen=True)
class Principal:
    user: User
    auth_type: str  # "jwt" | "api_key"
    permissions: frozenset[Perm] = field(default_factory=frozenset)
    api_key_id: str | None = None

    @property
    def id(self) -> str:
        return self.user.id

    @property
    def is_admin(self) -> bool:
        return self.user.role == Role.admin.value

    def has(self, perm: Perm) -> bool:
        return perm in self.permissions


def enforce_rate_limit(key: str, limit: int, window: int = 60) -> None:
    allowed, _remaining, retry = limiter.hit(key, limit, window)
    if not allowed:
        raise TooManyRequests("Límite de solicitudes excedido", headers={"Retry-After": str(retry)},
                              extra={"retry_after": retry})


@contextmanager
def query_slot(principal_id: str) -> Iterator[None]:
    s = get_settings()
    if not concurrency.acquire(principal_id, s.query_max_concurrent_per_user, s.query_max_concurrent_global):
        raise TooManyRequests("Demasiadas consultas simultáneas; reintente en unos segundos",
                              headers={"Retry-After": "2"}, extra={"retry_after": 2})
    try:
        yield
    finally:
        concurrency.release(principal_id)


def _auth_failure(request: Request, reason: str) -> Unauthorized:
    audit(request, "auth.failure", "failure", details={"reason": reason})
    return Unauthorized("Credenciales inválidas o ausentes")


def get_principal(
    request: Request,
    db: DbSession,
    bearer: Annotated[HTTPAuthorizationCredentials | None, Security(bearer_scheme)] = None,
    api_key: Annotated[str | None, Security(api_key_scheme)] = None,
) -> Principal:
    s = get_settings()
    # Limita fuerza bruta de credenciales por IP antes de cualquier trabajo costoso
    enforce_rate_limit(f"auth-ip:{client_ip(request)}", s.rate_limit_default_per_minute * 2)

    if bearer and api_key:
        raise _auth_failure(request, "multiple_credentials")

    if bearer:
        if bearer.scheme.lower() != "bearer":
            raise _auth_failure(request, "bad_scheme")
        try:
            claims = decode_access_token(bearer.credentials)
        except TokenError:
            raise _auth_failure(request, "invalid_token") from None
        user = db.get(User, claims["sub"])
        if not user or not user.is_active:
            raise _auth_failure(request, "inactive_user")
        # Cambio de contraseña / desactivación / reset incrementan token_version => JWT previos inválidos
        if claims.get("ver") != user.token_version:
            raise _auth_failure(request, "token_version_mismatch")
        # El rol se toma de la BD (no del token) para reflejar cambios inmediatamente
        principal = Principal(user=user, auth_type="jwt", permissions=permissions_for_role(user.role))

    elif api_key:
        prefix = parse_api_key(api_key)
        if not prefix:
            raise _auth_failure(request, "malformed_api_key")
        key = db.scalar(select(ApiKey).where(ApiKey.prefix == prefix))
        expected = key.key_hash if key else keyed_hash("dummy-" + prefix)
        if not constant_time_equals(keyed_hash(api_key), expected) or key is None:
            raise _auth_failure(request, "invalid_api_key")
        if key.revoked_at is not None or (key.expires_at and as_aware(key.expires_at) <= now()):
            raise _auth_failure(request, "expired_or_revoked_api_key")
        user = key.user
        if not user.is_active:
            raise _auth_failure(request, "inactive_user")
        # Intersección: scopes de la key ∩ permisos actuales del rol ∩ permitidos para keys
        scopes = {Perm(s_) for s_ in key.scopes if s_ in {p.value for p in Perm}}
        perms = frozenset(scopes & permissions_for_role(user.role) & API_KEY_ALLOWED_SCOPES)
        key.last_used_at = now()
        principal = Principal(user=user, auth_type="api_key", permissions=perms, api_key_id=key.id)
    else:
        raise Unauthorized("Se requiere autenticación (Bearer JWT o X-API-Key)")

    enforce_rate_limit(f"principal:{principal.id}", s.rate_limit_default_per_minute)
    request.state.principal_id = principal.id
    return principal


CurrentPrincipal = Annotated[Principal, Depends(get_principal)]


def require(*perms: Perm):
    """Dependencia que exige todos los permisos indicados."""
    def _checker(request: Request, principal: CurrentPrincipal) -> Principal:
        missing = [p for p in perms if not principal.has(p)]
        if missing:
            audit(request, "authz.denied", "denied", actor_id=principal.id, actor_type=principal.auth_type,
                  resource=request.url.path, details={"missing": [m.value for m in missing]})
            raise Forbidden("No tiene permisos para esta operación")
        return principal
    return _checker


def require_jwt(principal: CurrentPrincipal) -> Principal:
    """Operaciones sensibles (gestión de credenciales) sólo con sesión de usuario, nunca con API key."""
    if principal.auth_type != "jwt":
        raise Forbidden("Esta operación requiere autenticación de usuario (JWT)")
    return principal


# ---------------------------------------------------------------- autorización a nivel de objeto (BOLA)
def can_access_connection(db: Session, principal: Principal, conn: DbConnection) -> bool:
    if principal.is_admin or conn.owner_id == principal.id:
        return True
    return db.scalar(
        select(ConnectionGrant.id).where(
            ConnectionGrant.connection_id == conn.id, ConnectionGrant.user_id == principal.id
        )
    ) is not None


def can_manage_connection(principal: Principal, conn: DbConnection) -> bool:
    if principal.has(Perm.CONNECTIONS_MANAGE_ALL):
        return True
    return principal.has(Perm.CONNECTIONS_CREATE) and conn.owner_id == principal.id


def get_accessible_connection(db: Session, principal: Principal, connection_id: str) -> DbConnection:
    conn = db.get(DbConnection, connection_id)
    # Se responde 404 tanto si no existe como si no hay acceso: no se revela su existencia
    if conn is None or not can_access_connection(db, principal, conn):
        raise NotFound("Conexión no encontrada")
    return conn
