"""Exploración del catálogo de la BD destino: esquemas, tablas, vistas y columnas."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query

from app.api.deps import DbSession, Principal, get_accessible_connection, require
from app.connectors import introspection
from app.core.permissions import Perm
from app.query.schemas import IDENT_PATTERN
from app.schemas.api import DbObjectDetail, DbObjectOut

router = APIRouter(prefix="/connections/{connection_id}", tags=["Metadatos"])
ConnId = Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")]
Schema = Annotated[str | None, Query(pattern=IDENT_PATTERN, max_length=128, description="Esquema (opcional)")]
MetaReader = Annotated[Principal, Depends(require(Perm.METADATA_READ))]


@router.get("/schemas", response_model=list[str], summary="Listar esquemas",
            description="Esquemas visibles para el usuario de BD de la conexión, filtrados por `allowed_objects`.")
def list_schemas(connection_id: ConnId, db: DbSession, principal: MetaReader) -> list[str]:
    conn = get_accessible_connection(db, principal, connection_id)
    return introspection.list_schemas(conn)


@router.get("/objects", response_model=list[DbObjectOut], response_model_by_alias=True,
            summary="Listar tablas y vistas",
            description="Tablas y vistas de un esquema (por defecto el `default_schema` de la conexión).")
def list_objects(connection_id: ConnId, db: DbSession, principal: MetaReader, schema: Schema = None):
    conn = get_accessible_connection(db, principal, connection_id)
    return [DbObjectOut(**o) for o in introspection.list_objects(conn, schema)]


@router.get("/objects/{object_name}", response_model=DbObjectDetail, response_model_by_alias=True,
            summary="Describir tabla o vista",
            description="Columnas (nombre, tipo, nulabilidad, PK) y claves foráneas. Útil para construir joins.",
            responses={404: {"description": "Objeto inexistente o no permitido"}})
def describe_object(connection_id: ConnId, object_name: Annotated[str, Path(pattern=IDENT_PATTERN, max_length=128)],
                    db: DbSession, principal: MetaReader, schema: Schema = None):
    conn = get_accessible_connection(db, principal, connection_id)
    return DbObjectDetail(**introspection.describe_object(conn, schema, object_name))
