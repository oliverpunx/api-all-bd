"""Introspección de esquemas/tablas/vistas/columnas con caché y control de objetos permitidos."""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any, TypeVar

from sqlalchemy import MetaData, Table, inspect
from sqlalchemy.exc import DBAPIError, NoSuchTableError, SQLAlchemyError

from app.connectors.registry import engine_manager
from app.core.config import get_settings
from app.core.errors import NotFound, UpstreamError, UpstreamTimeout
from app.db.models import DbConnection

logger = logging.getLogger("app.connectors")
T = TypeVar("T")

_TIMEOUT_MARKERS = ("timeout", "timed out", "canceling statement", "max_execution_time",
                    "max_statement_time", "dpy-4024", "hyt00", "ora-01013", "query execution was interrupted")


def translate_db_error(exc: Exception, conn_id: str) -> Exception:
    """Convierte errores del driver en errores genéricos: nunca se filtra el mensaje al cliente."""
    msg = str(getattr(exc, "orig", exc)).lower()
    logger.warning("Error en BD destino", extra={"connection_id": conn_id, "error_type": type(exc).__name__})
    if any(m in msg for m in _TIMEOUT_MARKERS):
        return UpstreamTimeout()
    if isinstance(exc, DBAPIError) and exc.connection_invalidated:
        return UpstreamError("Se perdió la conexión con la base de datos destino")
    return UpstreamError("La base de datos destino rechazó la operación o no está disponible")


class MetadataCache:
    def __init__(self) -> None:
        self._data: dict[tuple, tuple[float, Any]] = {}
        self._lock = threading.Lock()

    def get_or_set(self, key: tuple, factory: Callable[[], T]) -> T:
        ttl = get_settings().metadata_cache_ttl_seconds
        now = time.monotonic()
        with self._lock:
            hit = self._data.get(key)
            if hit and now - hit[0] < ttl:
                return hit[1]
        value = factory()
        with self._lock:
            self._data[key] = (now, value)
        return value

    def invalidate(self, connection_id: str) -> None:
        with self._lock:
            for k in [k for k in self._data if k[0] == connection_id]:
                del self._data[k]

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


metadata_cache = MetadataCache()


def object_allowed(conn: DbConnection, schema: str | None, name: str) -> bool:
    """`allowed_objects` admite 'tabla', 'esquema.tabla' o 'esquema.*'.

    La comparación es EXACTA (sensible a mayúsculas): en PostgreSQL/Oracle `orders` y `"ORDERS"` pueden ser
    objetos distintos, por lo que una comparación case-insensitive permitiría eludir la allowlist.
    """
    if not conn.allowed_objects:
        return True
    sch = schema or conn.default_schema
    for entry in conn.allowed_objects:
        if "." in entry:
            es, en = entry.split(".", 1)
            if es == sch and en in ("*", name):
                return True
        elif entry == name and (sch is None or sch == conn.default_schema):
            return True
    return False


def _run(conn: DbConnection, fn: Callable[[Any], T]) -> T:
    try:
        engine = engine_manager.get(conn)
        return fn(engine)
    except NotFound:
        raise
    except SQLAlchemyError as exc:
        raise translate_db_error(exc, conn.id) from None


def list_schemas(conn: DbConnection) -> list[str]:
    def _f(engine):
        return metadata_cache.get_or_set((conn.id, "schemas"), lambda: inspect(engine).get_schema_names())
    schemas = _run(conn, _f)
    if conn.allowed_objects:
        allowed_schemas = {e.split(".")[0] for e in conn.allowed_objects if "." in e}
        if conn.default_schema:
            allowed_schemas.add(conn.default_schema)
        schemas = [s for s in schemas if s in allowed_schemas]
    return schemas


def list_objects(conn: DbConnection, schema: str | None) -> list[dict[str, str]]:
    schema = schema or conn.default_schema

    def _f(engine):
        def load():
            insp = inspect(engine)
            tables = [{"name": t, "type": "table"} for t in insp.get_table_names(schema=schema)]
            views = [{"name": v, "type": "view"} for v in insp.get_view_names(schema=schema)]
            return sorted(tables + views, key=lambda o: o["name"].lower())
        return metadata_cache.get_or_set((conn.id, "objects", schema), load)

    objs = _run(conn, _f)
    return [o | {"schema": schema} for o in objs if object_allowed(conn, schema, o["name"])]


def describe_object(conn: DbConnection, schema: str | None, name: str) -> dict[str, Any]:
    schema = schema or conn.default_schema
    table = reflect_table(conn, schema, name)
    pk = {c.name for c in table.primary_key.columns}
    columns = [
        {
            "name": c.name,
            "type": str(c.type) if not _is_null_type(c) else "UNKNOWN",
            "nullable": bool(c.nullable),
            "primary_key": c.name in pk,
        }
        for c in table.columns
    ]
    def _fks(engine):
        return metadata_cache.get_or_set((conn.id, "fks", schema, name),
                                         lambda: inspect(engine).get_foreign_keys(name, schema=schema))
    fks = []
    for fk in _run(conn, _fks):
        ref_schema, ref_table = fk.get("referred_schema"), fk.get("referred_table")
        if not ref_table or not object_allowed(conn, ref_schema or schema, ref_table):
            continue  # no se revelan objetos fuera de allowed_objects
        fks.append({
            "columns": fk.get("constrained_columns", []),
            "references": f"{ref_schema}.{ref_table}" if ref_schema else ref_table,
            "referred_columns": fk.get("referred_columns", []),
        })
    return {"schema": schema or conn.default_schema, "name": table.name, "columns": columns, "foreign_keys": fks}


def _is_null_type(c) -> bool:
    try:
        str(c.type)
        return False
    except Exception:  # noqa: BLE001 - tipos exóticos de algunos drivers
        return True


def reflect_table(conn: DbConnection, schema: str | None, name: str) -> Table:
    schema = schema or conn.default_schema
    if not object_allowed(conn, schema, name):
        raise NotFound(f"Objeto no encontrado: {name}")

    def _f(engine):
        def load():
            try:
                # resolve_fks=False: no se reflejan (ni exponen) tablas referenciadas fuera de la allowlist
                return Table(name, MetaData(), schema=schema, autoload_with=engine, resolve_fks=False)
            except NoSuchTableError:
                return None
        return metadata_cache.get_or_set((conn.id, "table", schema, name), load)

    try:
        table = _run(conn, _f)
    except SQLAlchemyError as exc:  # pragma: no cover
        raise translate_db_error(exc, conn.id) from None
    if table is None or len(table.columns) == 0:
        raise NotFound(f"Objeto no encontrado: {name}")
    return table


def test_connectivity(conn: DbConnection) -> dict[str, Any]:
    from sqlalchemy import literal, select

    def _f(engine):
        start = time.perf_counter()
        with engine.connect() as c:
            c.execute(select(literal(1))).scalar()
            version = engine.dialect.server_version_info
        return {"ok": True, "latency_ms": round((time.perf_counter() - start) * 1000, 2),
                "server_version": ".".join(map(str, version)) if version else None}

    return _run(conn, _f)
