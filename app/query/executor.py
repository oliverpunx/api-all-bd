"""Ejecución de consultas compiladas y serialización segura de resultados."""
from __future__ import annotations

import base64
import datetime as dt
import time
import uuid
from decimal import Decimal
from typing import Any

from sqlalchemy.exc import SQLAlchemyError

from app.connectors.introspection import translate_db_error
from app.connectors.registry import engine_manager
from app.core.config import get_settings
from app.db.models import DbConnection
from app.query.builder import BuiltQuery, QueryBuilder
from app.query.schemas import QueryRequest

MAX_CELL_CHARS = 65_536
FETCH_BATCH = 500


def _approx_size(values: list[Any]) -> int:
    return sum(len(v) if isinstance(v, str) else 16 for v in values) + 8 * len(values)


def serialize(value: Any) -> Any:
    if value is None or isinstance(value, bool | int | float | str):
        if isinstance(value, str) and len(value) > MAX_CELL_CHARS:
            return value[:MAX_CELL_CHARS]
        return value
    if isinstance(value, Decimal):
        # Preserva precisión: números con más de 15 dígitos significativos se devuelven como texto
        if value == value.to_integral_value() and abs(value) < 2**53:
            return int(value)
        return float(value) if len(value.as_tuple().digits) <= 15 else str(value)
    if isinstance(value, dt.datetime | dt.date | dt.time):
        return value.isoformat()
    if isinstance(value, dt.timedelta):
        return value.total_seconds()
    if isinstance(value, bytes | bytearray | memoryview):
        return base64.b64encode(bytes(value)[:MAX_CELL_CHARS]).decode()
    if isinstance(value, uuid.UUID):
        return str(value)
    return str(value)[:MAX_CELL_CHARS]


def build(conn: DbConnection, req: QueryRequest) -> BuiltQuery:
    return QueryBuilder(conn, req).build()


def execute(conn: DbConnection, req: QueryRequest) -> dict[str, Any]:
    built = build(conn, req)
    engine = engine_manager.get(conn)
    budget = get_settings().query_max_response_bytes
    used = 0
    rows: list = []
    truncated = False
    start = time.perf_counter()
    try:
        with engine.connect() as c:
            # stream_results: cursor del lado servidor donde el driver lo soporta (memoria acotada)
            result = c.execution_options(stream_results=True, max_row_buffer=FETCH_BATCH).execute(built.statement)
            keys = list(result.keys())
            col_types = [str(getattr(col, "type", "")) for col in built.statement.selected_columns]
            while not truncated:
                batch = result.fetchmany(FETCH_BATCH)
                if not batch:
                    break
                for r in batch:
                    if len(rows) >= built.limit:
                        truncated = True
                        break
                    values = [serialize(v) for v in r]
                    used += _approx_size(values)
                    if used > budget:  # tope de tamaño total de respuesta
                        truncated = True
                        break
                    rows.append(values if req.output == "arrays" else dict(zip(keys, values, strict=False)))
            result.close()
            c.rollback()  # nunca se confirma nada
    except SQLAlchemyError as exc:
        raise translate_db_error(exc, conn.id) from None
    elapsed = round((time.perf_counter() - start) * 1000, 2)
    columns = [{"name": k, "type": t or "UNKNOWN"} for k, t in zip(keys, col_types, strict=False)]
    return {
        "columns": columns, "rows": rows, "row_count": len(rows), "truncated": truncated,
        "limit": built.limit, "offset": built.offset, "elapsed_ms": elapsed,
        "_tables": built.tables,
    }


def preview(conn: DbConnection, req: QueryRequest) -> dict[str, Any]:
    built = build(conn, req)
    engine = engine_manager.get(conn)
    compiled = built.statement.compile(dialect=engine.dialect)
    params = {k: type(v).__name__ for k, v in compiled.params.items()}
    return {"sql": str(compiled), "parameters": params, "dialect": engine.dialect.name, "limit": built.limit}
