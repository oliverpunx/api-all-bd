"""Ejecución de consultas mediante el DSL JSON."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Path, Request

from app.api.deps import DbSession, Principal, enforce_rate_limit, get_accessible_connection, query_slot, require
from app.core.audit import audit
from app.core.config import get_settings
from app.core.errors import APIError
from app.core.permissions import Perm
from app.query import executor
from app.query.schemas import QueryPreviewResponse, QueryRequest, QueryResponse

router = APIRouter(prefix="/connections/{connection_id}/query", tags=["Consultas"])
ConnId = Annotated[str, Path(pattern=r"^[0-9a-f]{32}$")]
Querier = Annotated[Principal, Depends(require(Perm.QUERY_EXECUTE))]

_DESC = """
Ejecuta una consulta **SELECT** descrita con el DSL JSON (ver `docs/QUERY_DSL.md`).

* Una o varias tablas/vistas con `joins` (`inner`, `left`, `full`).
* Filtros anidados `and` / `or` / `not` con operadores `eq, ne, gt, gte, lt, lte, in, not_in, between,
  like, not_like, ilike, starts_with, ends_with, contains, is_null, is_not_null`.
* Agregados `count, count_distinct, sum, avg, min, max` con `group_by` y `having`.
* Orden, `distinct`, paginación `limit`/`offset` (offset exige `order_by`).

Seguridad: no se acepta SQL; los identificadores se validan contra el catálogo real y la allowlist de la
conexión, todos los valores van como parámetros enlazados, la sesión es de sólo lectura con timeout, y el
número de filas está acotado por el servidor. `truncated=true` indica que hay más filas.
"""


def _audit_query(request: Request, principal: Principal, conn_id: str, outcome: str, **details) -> None:
    audit(request, "query.execute", outcome, actor_id=principal.id, actor_type=principal.auth_type,
          resource=f"connection:{conn_id}", details=details)


@router.post("", response_model=QueryResponse, summary="Ejecutar consulta", description=_DESC,
             responses={404: {"description": "Conexión/objeto no encontrado"},
                        422: {"description": "DSL inválido o columna/tabla desconocida"},
                        502: {"description": "Error en la BD destino"}, 504: {"description": "Timeout"}})
def run_query(connection_id: ConnId, body: QueryRequest, request: Request, db: DbSession,
              principal: Querier) -> QueryResponse:
    enforce_rate_limit(f"query:{principal.id}", get_settings().rate_limit_query_per_minute)
    conn = get_accessible_connection(db, principal, connection_id)
    try:
        with query_slot(principal.id):
            result = executor.execute(conn, body)
    except APIError as exc:
        _audit_query(request, principal, conn.id, "failure", error=exc.code,
                     source=body.source.table, joins=len(body.joins))
        raise
    tables = result.pop("_tables")
    _audit_query(request, principal, conn.id, "success", tables=tables, rows=result["row_count"],
                 elapsed_ms=result["elapsed_ms"], truncated=result["truncated"])
    return QueryResponse(**result)


@router.post("/preview", response_model=QueryPreviewResponse, summary="Previsualizar SQL generado",
             description="Compila el DSL y devuelve el SQL que se ejecutaría (con marcadores de parámetros, sin "
                         "valores) sin ejecutarlo. Útil para depurar y revisar planes de ejecución.")
def preview_query(connection_id: ConnId, body: QueryRequest, request: Request, db: DbSession,
                  principal: Querier) -> QueryPreviewResponse:
    enforce_rate_limit(f"query:{principal.id}", get_settings().rate_limit_query_per_minute)
    conn = get_accessible_connection(db, principal, connection_id)
    with query_slot(principal.id):
        out = executor.preview(conn, body)
    audit(request, "query.preview", "success", actor_id=principal.id, actor_type=principal.auth_type,
          resource=f"connection:{conn.id}", details={"source": body.source.table, "joins": len(body.joins)})
    return QueryPreviewResponse(**out)
