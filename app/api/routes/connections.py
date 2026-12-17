"""Gestión de conexiones a bases de datos destino y permisos de acceso (grants)."""
from __future__ import annotations

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Request, status
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError

from app.api.deps import (
    DbSession,
    Principal,
    can_manage_connection,
    enforce_rate_limit,
    get_accessible_connection,
    query_slot,
    require,
    require_jwt,
)
from app.connectors.introspection import test_connectivity
from app.connectors.network import validate_target
from app.connectors.registry import engine_manager, get_dialect, sqlite_path, supported_dialects, validate_options
from app.core.audit import audit
from app.core.errors import Conflict, Forbidden, NotFound, Unprocessable, UpstreamError, UpstreamTimeout
from app.core.permissions import Perm
from app.core.security import encrypt_secret
from app.db.models import ConnectionGrant, DbConnection, User
from app.schemas.api import (
    ConnectionCreate,
    ConnectionOut,
    ConnectionTestResult,
    ConnectionUpdate,
    DialectOut,
    GrantCreate,
    GrantOut,
    Page,
)

router = APIRouter(prefix="/connections", tags=["Conexiones"])
ConnId = Annotated[str, Path(pattern=r"^[0-9a-f]{32}$", description="ID de la conexión")]
Reader = Annotated[Principal, Depends(require(Perm.CONNECTIONS_READ))]


def _creator(principal: Principal = Depends(require(Perm.CONNECTIONS_CREATE))) -> Principal:
    return require_jwt(principal)


Creator = Annotated[Principal, Depends(_creator)]


def to_out(c: DbConnection, principal: Principal | None = None) -> ConnectionOut:
    """Propietario/admin ven todo; un usuario con grant ve sólo lo necesario para consultar."""
    full = principal is None or can_manage_connection(principal, c)
    return ConnectionOut(
        id=c.id, name=c.name, description=c.description, dialect=c.dialect,
        host=c.host if full else None, port=c.port if full else None,
        database=c.database if full else "***", username=c.username if full else None,
        has_password=bool(c.password_enc), options=(c.options or {}) if full else {},
        default_schema=c.default_schema, allowed_objects=c.allowed_objects, owner_id=c.owner_id,
        created_at=c.created_at, updated_at=c.updated_at,
    )


def _validate_and_apply(conn: DbConnection) -> None:
    """Valida la configuración completa de la conexión según su motor."""
    spec = get_dialect(conn.dialect)
    conn.options = validate_options(spec, conn.options or {})
    if spec.network:
        if not conn.host:
            raise Unprocessable("'host' es obligatorio para este motor")
        if not conn.username:
            raise Unprocessable("'username' es obligatorio para este motor")
        conn.port = conn.port or spec.default_port
        conn.host = validate_target(conn.host, conn.port)  # anti-SSRF
    else:
        conn.host, conn.port, conn.username, conn.password_enc = None, None, None, None
        sqlite_path(conn.database)


def _managed(db, principal: Principal, connection_id: str) -> DbConnection:
    conn = get_accessible_connection(db, principal, connection_id)
    if not can_manage_connection(principal, conn):
        raise Forbidden("Sólo el propietario o un administrador puede modificar esta conexión")
    return conn


# ------------------------------------------------------------------ catálogo
@router.get("/dialects", response_model=list[DialectOut], summary="Motores soportados",
            description="Lista los motores de BD soportados, su puerto por defecto y las opciones permitidas.")
def list_dialects(_: Reader) -> list[DialectOut]:
    return [
        DialectOut(key=d.key, label=d.label, default_port=d.default_port,
                   options={k: (sorted(o.allowed) if o.allowed else (o.pattern or "")) for k, o in d.options.items()})
        for d in supported_dialects()
    ]


# ------------------------------------------------------------------ CRUD
@router.get("", response_model=Page[ConnectionOut], summary="Listar conexiones accesibles",
            description="Devuelve sólo las conexiones que el usuario posee o que le fueron concedidas (admin: todas).")
def list_connections(db: DbSession, principal: Reader,
                     limit: Annotated[int, Query(ge=1, le=200)] = 50,
                     offset: Annotated[int, Query(ge=0, le=100_000)] = 0) -> Page[ConnectionOut]:
    q = select(DbConnection)
    if not principal.is_admin:
        granted = select(ConnectionGrant.connection_id).where(ConnectionGrant.user_id == principal.id)
        q = q.where(or_(DbConnection.owner_id == principal.id, DbConnection.id.in_(granted)))
    total = db.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = db.scalars(q.order_by(DbConnection.name).limit(limit).offset(offset)).all()
    return Page[ConnectionOut](items=[to_out(c, principal) for c in rows], total=total, limit=limit, offset=offset)


@router.post(
    "", response_model=ConnectionOut, status_code=status.HTTP_201_CREATED, summary="Registrar conexión",
    description=(
        "Registra una conexión a una BD destino. La contraseña se cifra con **AES-256-GCM** y nunca se devuelve. "
        "El host se valida contra la política de red (anti-SSRF). Las opciones del driver se validan contra una "
        "allowlist por motor. Recomendación: use un usuario de BD con privilegios **sólo SELECT**."
    ),
    responses={409: {"description": "Nombre duplicado"}, 422: {"description": "Configuración inválida"}},
)
def create_connection(body: ConnectionCreate, request: Request, db: DbSession, principal: Creator) -> ConnectionOut:
    conn = DbConnection(
        id=uuid.uuid4().hex, name=body.name, description=body.description, owner_id=principal.id,
        dialect=body.dialect, host=body.host, port=body.port, database=body.database, username=body.username,
        options=dict(body.options or {}), default_schema=body.default_schema, allowed_objects=body.allowed_objects,
    )
    _validate_and_apply(conn)
    if body.password is not None and get_dialect(conn.dialect).network:
        conn.password_enc = encrypt_secret(body.password.get_secret_value(), conn.id)
    if db.scalar(select(DbConnection.id).where(func.lower(DbConnection.name) == body.name.lower())):
        raise Conflict("Ya existe una conexión con ese nombre")
    db.add(conn)
    try:
        db.flush()
    except IntegrityError:
        raise Conflict("Ya existe una conexión con ese nombre") from None
    audit(request, "connection.create", "success", actor_id=principal.id, actor_type="user",
          resource=f"connection:{conn.id}", details={"dialect": conn.dialect, "host": conn.host})
    return to_out(conn)


@router.get("/{connection_id}", response_model=ConnectionOut, summary="Obtener conexión",
            responses={404: {"description": "No existe o no tiene acceso"}})
def get_connection(connection_id: ConnId, db: DbSession, principal: Reader) -> ConnectionOut:
    return to_out(get_accessible_connection(db, principal, connection_id), principal)


@router.patch("/{connection_id}", response_model=ConnectionOut, summary="Actualizar conexión",
              description="Actualización parcial. Revalida toda la configuración e invalida el pool de conexiones.")
def update_connection(connection_id: ConnId, body: ConnectionUpdate, request: Request, db: DbSession,
                      principal: Creator) -> ConnectionOut:
    conn = _managed(db, principal, connection_id)
    data = body.model_dump(exclude_unset=True, exclude={"password"})
    new_name = data.get("name")
    if new_name and new_name.lower() != conn.name.lower() and db.scalar(
        select(DbConnection.id).where(func.lower(DbConnection.name) == new_name.lower())
    ):
        raise Conflict("Ya existe una conexión con ese nombre")
    target_fields = {"host", "port", "username", "database", "options"}
    changes_target = any(f in data and data[f] != getattr(conn, f) for f in target_fields)
    if changes_target and conn.password_enc and body.password is None:
        # Evita reenviar la contraseña almacenada a un servidor distinto (exfiltración de credenciales)
        raise Unprocessable("Al cambiar host, puerto, usuario, base de datos u opciones debe enviar la contraseña")
    for field, value in data.items():
        if field in ("name", "database") and value is None:
            continue
        setattr(conn, field, dict(value) if field == "options" and value is not None else value)
    _validate_and_apply(conn)
    if body.password is not None and get_dialect(conn.dialect).network:
        conn.password_enc = encrypt_secret(body.password.get_secret_value(), conn.id)
    db.flush()
    engine_manager.invalidate(conn.id)
    audit(request, "connection.update", "success", actor_id=principal.id, actor_type="user",
          resource=f"connection:{conn.id}",
          details={"fields": sorted(data) + (["password"] if body.password is not None else [])})
    return to_out(conn)


@router.delete("/{connection_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Eliminar conexión")
def delete_connection(connection_id: ConnId, request: Request, db: DbSession, principal: Creator) -> None:
    conn = _managed(db, principal, connection_id)
    db.delete(conn)
    engine_manager.invalidate(connection_id)
    audit(request, "connection.delete", "success", actor_id=principal.id, actor_type="user",
          resource=f"connection:{connection_id}")


@router.post("/{connection_id}/test", response_model=ConnectionTestResult, summary="Probar conectividad",
             description="Abre una conexión y ejecuta `SELECT 1`. Devuelve latencia y versión del servidor. "
                         "Los errores del driver se devuelven de forma genérica (502/504).",
             responses={502: {"description": "BD no disponible"}, 504: {"description": "Timeout"}})
def test_connection(connection_id: ConnId, request: Request, db: DbSession, principal: Reader) -> ConnectionTestResult:
    enforce_rate_limit(f"conn-test:{principal.id}", 10)
    conn = get_accessible_connection(db, principal, connection_id)
    try:
        with query_slot(principal.id):
            result = test_connectivity(conn)
    except (UpstreamError, UpstreamTimeout) as exc:
        audit(request, "connection.test", "failure", actor_id=principal.id, actor_type=principal.auth_type,
              resource=f"connection:{conn.id}", details={"error": exc.code})
        # Respuesta uniforme (sin distinguir timeout/rechazo) para no servir como escáner de puertos internos
        raise UpstreamError("No fue posible conectar con la base de datos destino") from None
    audit(request, "connection.test", "success", actor_id=principal.id, actor_type=principal.auth_type,
          resource=f"connection:{conn.id}")
    return ConnectionTestResult(**result)


# ------------------------------------------------------------------ grants
@router.get("/{connection_id}/grants", response_model=list[GrantOut], summary="Listar accesos concedidos")
def list_grants(connection_id: ConnId, db: DbSession, principal: Creator) -> list[GrantOut]:
    conn = _managed(db, principal, connection_id)
    rows = db.scalars(select(ConnectionGrant).where(ConnectionGrant.connection_id == conn.id)).all()
    return [GrantOut.model_validate(g) for g in rows]


@router.post("/{connection_id}/grants", response_model=GrantOut, status_code=status.HTTP_201_CREATED,
             summary="Conceder acceso a un usuario",
             description="Permite que otro usuario consulte la conexión (lectura de metadatos y queries).")
def create_grant(connection_id: ConnId, body: GrantCreate, request: Request, db: DbSession,
                 principal: Creator) -> GrantOut:
    conn = _managed(db, principal, connection_id)
    user = db.get(User, body.user_id)
    if user is None or not user.is_active:
        raise NotFound("Usuario no encontrado")
    if user.id == conn.owner_id:
        raise Unprocessable("El propietario ya tiene acceso")
    if db.scalar(select(ConnectionGrant.id).where(ConnectionGrant.connection_id == conn.id,
                                                  ConnectionGrant.user_id == user.id)):
        raise Conflict("El usuario ya tiene acceso")
    grant = ConnectionGrant(connection_id=conn.id, user_id=user.id)
    db.add(grant)
    db.flush()
    audit(request, "connection.grant", "success", actor_id=principal.id, actor_type="user",
          resource=f"connection:{conn.id}", details={"user_id": user.id})
    return GrantOut.model_validate(grant)


@router.delete("/{connection_id}/grants/{user_id}", status_code=status.HTTP_204_NO_CONTENT,
               summary="Revocar acceso de un usuario")
def delete_grant(connection_id: ConnId, user_id: Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")],
                 request: Request, db: DbSession, principal: Creator) -> None:
    conn = _managed(db, principal, connection_id)
    grant = db.scalar(select(ConnectionGrant).where(ConnectionGrant.connection_id == conn.id,
                                                    ConnectionGrant.user_id == user_id))
    if grant is None:
        raise NotFound("Acceso no encontrado")
    db.delete(grant)
    audit(request, "connection.revoke", "success", actor_id=principal.id, actor_type="user",
          resource=f"connection:{conn.id}", details={"user_id": user_id})

